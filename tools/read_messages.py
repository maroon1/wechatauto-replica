# -*- coding: utf-8 -*-
"""微信 4.x 数据库消息读取 / 监听独立脚本（不依赖 wechatauto 包）。

与 ``tools/extract_keys.py`` 配套：前者负责从 Weixin.exe 进程内存提取各库
密钥，本脚本拿密钥解库读消息。依赖：标准库 + ``cryptography``（AES-CBC）；
``zstandard`` 可选，用于解压长文本消息（缺失时退化为 ``[类型]`` 占位）。

原理（与 wechatauto/db.py 同源，精简为单文件）：

    1. 从 keys.json 读取每个库的 32 字节 SQLCipher 4 密钥（``--keys`` 指定，
       默认取 ``%TEMP%\\wechatauto_db\\<账号>\\keys.json``）；
    2. 按页 AES-256-CBC 解密主库到临时目录，再把 ``-wal`` 里**已提交**的帧
       按页号合并进来（新消息先落 WAL，约 10 秒后才 checkpoint 进主库，
       不合并 WAL 就读不到最新消息）；
    3. 会话微信号 → ``Msg_<md5(username)>`` 表，跨 ``message_N.db`` 分片合并
       按 ``sort_seq`` 排序；``real_sender_id`` 按**行所在分片**的 ``Name2Id``
       反查成 username；
    4. 监听 = 以 ``sort_seq`` 为水位增量轮询，WAL 有变化就重新合并再查。

用法（Windows，微信已登录且已用 extract_keys.py 拿到 keys.json）：

    python tools/read_messages.py --list-sessions
    python tools/read_messages.py 文件传输助手 --limit 20
    python tools/read_messages.py wxid_xxx 12345@chatroom --limit 50
    python tools/read_messages.py --watch 文件传输助手
    python tools/read_messages.py --watch --all
    python tools/read_messages.py --keys D:\\keys.json --list-sessions
    python tools/read_messages.py --export chat.json 文件传输助手 --limit 10000
    python tools/read_messages.py --media --out-dir D:\\out 文件传输助手
    python tools/read_messages.py --media --cfg-dword 123456789 文件传输助手
    python tools/read_messages.py --media --voice-to-wav 文件传输助手

媒体（``--media``）：

    图片  msg/attach/<md5(会话)>/<年-月>/Img/<md5>.dat（微信 V2 加密）。
          缓存文件名用的是 ``packed_info_data`` 里的 md5，不是消息 XML 的 md5。
          V2 = 首块 AES-128-ECB + 尾部单字节 XOR；XOR key 可从缩略图尾部
          ``FF D9`` 反推，**AES key 必须由 cfgDword 派生**
          （``MD5(str(cfgDword)+wxid)[:16]``），而 cfgDword 只存在于
          Weixin.exe 进程内存——需在 Windows 上用 extract_keys.py 提取，
          再用 ``--cfg-dword`` 传入；或直接 ``--image-key`` 给 AES key。
    语音  media_*.db 的 VoiceInfo.voice_data 是 SILK **明文**，与密钥无关，
          直接落盘 .silk。SILK 是 Skype/微信的私有编码，系统播放器都不认，
          要听需转 WAV：加 ``--voice-to-wav``（需 ``pip install pilk``，跨平台；
          或用仓库内 wechatauto/bin/silkdec.exe，仅 Windows）。**ffmpeg 解不了
          裸 .silk 流**，别指望它。注意微信只把播放/接收过的语音写进 VoiceInfo，
          没落盘的取不到。

媒体消息的返回结构（``get_messages()`` 的每个 dict）：

    {
      "type": "图片" | "语音",
      "content": "[图片 157×210 376.6 KB md5=3630aef2]",   # 一行可读摘要
      "md5": "<缓存文件名用的 md5>",                        # save_image() 的入参
      "media": {                                            # 结构化元信息
        "length": 385689,            # 图片原件字节数 / 语音音频字节数
        "cdnthumbwidth": 157, "cdnthumbheight": 210,   # 图片缩略图尺寸
        "md5": "3630aef2...",        # 图片内容 md5
        "aeskey": "6df400e3...",     # CDN 下载用的 aeskey（非本地解密 key）
        "voicelength": 2120,         # 语音时长（毫秒）
        "voiceformat": 4,            # 语音编码格式
        "cache_md5": "ac3a0601..."   # 本地 .dat 文件名用的 md5
      }
    }

    用法：``media.save_image(user, m["md5"], m["local_id"])`` /
    ``media.save_voice(user, m["local_id"])`` 拿到本地文件路径。

退出码：0 = 成功；2 = 环境/参数/密钥问题（未找到库、密钥不匹配等）。
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import hmac
import json
import os
import queue
import re
import shutil
import sqlite3
import struct
import sys
import tempfile
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:  # 环境问题在 main 里统一提示
    Cipher = algorithms = modes = None

PAGE_SZ = 4096
RESERVE_SZ = 80          # 页尾保留：IV(16) + HMAC(64)
WAL_HEADER_SZ = 32       # WCDB WAL 文件头
WAL_FRAME_SZ = 4120      # 帧头 24 字节(大端 pgno + 提交标记 + salt + 校验) + 4096 加密页

MSG_TYPE_NAMES = {
    1: "文本",
    3: "图片",
    34: "语音",
    43: "视频",
    47: "动画表情",
    48: "位置",
    49: "文件/链接/卡片",
    50: "音视频通话",
    10000: "系统消息",
    11000: "动画表情",
}

TAG = "[read_messages]"


def log(msg: str) -> None:
    print("%s %s" % (TAG, msg), flush=True)


# ---------------------------------------------------------------------------
# AES / SQLCipher 页解密
# ---------------------------------------------------------------------------
def _aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def verify_enc_key(enc_key: bytes, page1: bytes) -> bool:
    """SQLCipher 4 页 1 HMAC 校验（PBKDF2-HMAC-SHA512），确认密钥属于这个库。

    HMAC 密钥由 enc_key 对 ``salt^0x3A`` 做 2 次 PBKDF2 派生，长度固定 32 字节
    （与 extract_keys.py 一致）；写成 64 字节会全部校验失败。
    """
    if len(page1) < PAGE_SZ or len(enc_key) not in (32, 48):
        return False
    salt = page1[:16] if len(enc_key) == 32 else enc_key[32:48]
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key[:32], bytes(b ^ 0x3A for b in salt), 2, dklen=32)
    hm = hmac.new(mac_key, page1[16: PAGE_SZ - RESERVE_SZ + 16], hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    return hmac.compare_digest(hm.digest(), page1[PAGE_SZ - 64: PAGE_SZ])


def decrypt_page(key: bytes, page: bytes, pgno: int) -> bytes:
    """解密一页。页 1 前 16 字节是明文 salt，解密后补回标准 SQLite 头。"""
    iv = page[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + 16]
    if pgno == 1:
        enc = page[16: PAGE_SZ - RESERVE_SZ]
        return (b"SQLite format 3\x00"
                + _aes_cbc_decrypt(key[:32], iv, enc) + b"\x00" * RESERVE_SZ)
    return _aes_cbc_decrypt(key[:32], iv, page[: PAGE_SZ - RESERVE_SZ]) + b"\x00" * RESERVE_SZ


def quick_check_ok(path: str) -> bool:
    """PRAGMA quick_check 兜底：WAL 带入错位页时 schema 正常但数据页已坏。

    WCDB 环形 WAL 会在库中留下 ``Page N: never used`` 的账目空洞，这类页既不被
    b-tree 引用也不在 freelist，库完全可读，放行。
    """
    try:
        # 不用 ``file:`` URI：macOS 的临时目录在 /var/folders（符号链接）下，
        # sqlite 的 URI 解析会直接报 "unable to open database file"。解密缓存
        # 只读不改，普通 connect 足够。
        conn = sqlite3.connect(path)
        try:
            rows = conn.execute("PRAGMA quick_check").fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return False
    saw_ok = False
    for row in rows:
        for line in str(row[0]).splitlines():
            line = line.strip()
            if not line or line.startswith("*** in database main ***"):
                continue
            if line == "ok" or re.match(r"^Page \d+(?::| is) never used$", line):
                saw_ok = True
                continue
            return False
    return saw_ok


# ---------------------------------------------------------------------------
# 数据目录 / 账号 / 密钥
# ---------------------------------------------------------------------------
def find_account_dirs(db_dir: str) -> List[str]:
    """db_dir 下所有含 db_storage 子目录的账号目录（微信号不一定以 wxid_ 开头）。"""
    out = []
    try:
        for name in sorted(os.listdir(db_dir)):
            if os.path.isdir(os.path.join(db_dir, name, "db_storage")):
                out.append(os.path.join(db_dir, name))
    except OSError:
        pass
    return out


def collect_db_files(account_dir: str) -> List[Tuple[str, str]]:
    """账号 db_storage 下全部 .db → (相对路径, 绝对路径)；跳过 migrate 与 -wal/-shm。"""
    base = os.path.join(account_dir, "db_storage")
    out = []
    for root, _, names in os.walk(base):
        if os.path.normcase(os.path.relpath(root, base)).startswith("migrate"):
            continue
        for name in names:
            if name.endswith(".db") and not name.endswith(("-wal", "-shm")):
                path = os.path.join(root, name)
                out.append((os.path.relpath(path, base), path))
    return out


def default_keys_file(account: str) -> str:
    return os.path.join(tempfile.gettempdir(), "wechatauto_db", account, "keys.json")


# keys.json 里图片密钥种子的键名（extract_keys.py --write-cache 会写入）
_IMAGE_SEED_KEY = "__image_seed__"


def _merge_seed(seed: Dict[str, object], entry: dict) -> None:
    """合并 ``__image_seed__`` 条目：cfg_dword / image_digest 只在拿到时覆盖。"""
    if not isinstance(entry, dict):
        return
    cfg = entry.get("cfg_dword")
    if isinstance(cfg, int) and cfg > 0:
        seed["cfg_dword"] = cfg
    digest = entry.get("image_digest")
    if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{32}", digest):
        seed["image_digest"] = digest


def _norm_rel(rel: str) -> str:
    """库相对路径统一成正斜杠：keys.json 可能来自 Windows（``message\\x.db``），
    而本机 os.walk 在 macOS/Linux 上产出 ``message/x.db``，两边要能对上。"""
    return rel.replace("\\", "/").lstrip("/")


def load_keys(path: Optional[str], account: str) -> Dict[str, bytes]:
    """读取 keys.json，兼容两种格式：

    - ``{库相对路径: hex}``：extract_keys.py ``--write-cache`` 写出的单层格式；
    - ``{账号: {库相对路径: hex}}``：extract_keys.py ``--out`` 产出的两层格式，
      此时只取 ``account`` 对应的那个账号（其它账号的密钥对本账号无用）。

    未指定路径时在 ``%TEMP%\\wechatauto_db\\`` 下按「本账号 → .bak → 其它账号」
    依次找，全部条目会在 :class:`DecryptedDB` 里按页 1 HMAC 过滤，跨账号拿到
    的错误密钥不会被采用。``--keys`` 指定但文件不存在直接报错。
    """
    paths: List[str] = []
    if path:
        if not os.path.exists(path):
            raise RuntimeError("密钥文件不存在: %s" % path)
        paths.append(path)
    else:
        base = os.path.dirname(default_keys_file(account))
        try:
            names = sorted(os.listdir(base))
        except OSError:
            names = []
        for name in [account] + [n for n in names if n != account]:
            for cand in (os.path.join(base, name, "keys.json"),):
                for p in (cand, cand + ".bak"):
                    if os.path.exists(p) and p not in paths:
                        paths.append(p)
    keys: Dict[str, bytes] = {}
    seed: Dict[str, object] = {}
    for p in paths:
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as e:
            log("读取 %s 失败：%r" % (p, e))
            continue
        if not isinstance(data, dict):
            continue
        for rel, hexkey in data.items():
            # 两层格式：值是 dict → 这是账号目录，只展开当前账号
            if isinstance(hexkey, dict):
                if rel == _IMAGE_SEED_KEY:
                    _merge_seed(seed, hexkey)
                    continue
                if rel != account:
                    continue
                for sub_rel, sub_key in hexkey.items():
                    if sub_rel == _IMAGE_SEED_KEY and isinstance(sub_key, dict):
                        _merge_seed(seed, sub_key)
                        continue
                    try:
                        keys[_norm_rel(sub_rel)] = bytes.fromhex(sub_key)
                    except (ValueError, TypeError):
                        continue
                continue
            try:
                keys[_norm_rel(rel)] = bytes.fromhex(hexkey)
            except (ValueError, TypeError):
                continue
    if seed:
        keys[_IMAGE_SEED_KEY] = json.dumps(seed).encode()
    return keys


def _latest_account(db_dir: str) -> Optional[str]:
    """多个账号时选最近有写入的那个（登录中的账号 .db 一直在变）。"""
    best = None
    for d in find_account_dirs(db_dir):
        recent = 0
        for root, _, files in os.walk(os.path.join(d, "db_storage")):
            for f in files:
                if f.endswith(".db"):
                    try:
                        recent = max(recent, os.path.getmtime(os.path.join(root, f)))
                    except OSError:
                        pass
        if best is None or recent > best[0]:
            best = (recent, d)
    return best[1] if best else None


def auto_detect_db_dir() -> Optional[str]:
    """复用 extract_keys.py 的数据目录探测（配置文件 → 注册表 → 文档目录）。"""
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from extract_keys import auto_detect_db_dir as _detect  # type: ignore
        return _detect()
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 解密缓存：主库 + WAL 合并
# ---------------------------------------------------------------------------
class DecryptedDB:
    """一个账号的解密库集合：按需解密 + WAL 合并，结果按「源库/WAL 签名」缓存。

    签名 = (主库 mtime/size, WAL mtime/size)。监听时每次轮询比对签名，变化才重新
    解密合并；微信 checkpoint 会就地改写主库页，所以主库签名变化也必须重建。
    """

    def __init__(self, account_dir: str, keys: Dict[str, bytes],
                 workdir: Optional[str] = None):
        self.account_dir = account_dir
        self.account = os.path.basename(account_dir.rstrip("\\/"))
        self.workdir = workdir or os.path.join(
            tempfile.gettempdir(), "wechatauto_db", self.account, "read_cache")
        self.db_files = collect_db_files(account_dir)
        # 保留原始密钥表：``__image_seed__`` 这类非库密钥的条目也要能取到
        self.keys = dict(keys or {})
        # RLock：DBHandle.execute 持锁后再调 _connection（同样取锁），需可重入
        self._lock = threading.RLock()
        self._conns: Dict[str, sqlite3.Connection] = {}
        self._signature: Dict[str, Tuple] = {}
        # 预校验：只保留页 1 HMAC 能过的密钥；48 字节若按 32 字节能验过则截回 32
        self.keyed: Dict[str, bytes] = {}
        for rel, path in self.db_files:
            key = keys.get(_norm_rel(rel)) or keys.get(rel)
            if not key:
                continue
            try:
                with open(path, "rb") as f:
                    page1 = f.read(PAGE_SZ)
            except OSError:
                continue
            if len(key) == 48 and verify_enc_key(key[:32], page1):
                key = key[:32]
            if verify_enc_key(key, page1):
                self.keyed[rel] = key

    def _db_path(self, rel: str) -> str:
        for r, path in self.db_files:
            if r == rel:
                return path
        raise KeyError(rel)

    def _wal_path(self, rel: str) -> Optional[str]:
        wal = self._db_path(rel) + "-wal"
        return wal if os.path.exists(wal) else None

    @staticmethod
    def _file_sig(path: str) -> Tuple[float, int]:
        st = os.stat(path)
        return (st.st_mtime, st.st_size)

    def _sig(self, rel: str) -> Tuple:
        src = self._file_sig(self._db_path(rel))
        wal = self._wal_path(rel)
        return (src, self._file_sig(wal) if wal else None)

    def _decrypt_file(self, src: str, dst: str, key: bytes) -> None:
        size = os.path.getsize(src)
        pages = size // PAGE_SZ + (1 if size % PAGE_SZ else 0)
        with open(src, "rb") as fin, open(dst, "wb") as fout:
            for pgno in range(1, pages + 1):
                page = fin.read(PAGE_SZ)
                if not page:
                    break
                if len(page) < PAGE_SZ:
                    page += b"\x00" * (PAGE_SZ - len(page))
                fout.write(decrypt_page(key, page, pgno))

    def _merge_wal(self, dst: str, wal_path: str, key: bytes) -> int:
        """把 -wal 已提交帧按页号合并进解密后的主库，返回应用帧数。

        帧头 24 字节大端：[0:4] 页号, [4:8] 提交标记, [8:16] salt, [16:24] 校验和。
        只合并 salt 与 WAL 头一致的帧，且截止到最后一个提交帧——之后的帧属于
        未提交事务，合进去会用半截页覆盖主库。每帧解密后做页类型合法性检查。
        """
        wal_size = os.path.getsize(wal_path)
        n = (wal_size - WAL_HEADER_SZ) // WAL_FRAME_SZ
        if n <= 0:
            return 0
        with open(wal_path, "rb") as wal:
            hdr = wal.read(WAL_HEADER_SZ)
            if len(hdr) < WAL_HEADER_SZ:
                return 0
            wal_salt = hdr[16:24]
            last_commit = -1
            for i in range(n):
                wal.seek(WAL_HEADER_SZ + i * WAL_FRAME_SZ)
                fh = wal.read(24)
                if len(fh) < 24:
                    break
                if fh[8:16] == wal_salt and struct.unpack(">I", fh[4:8])[0]:
                    last_commit = i
            merge_end = last_commit + 1 if last_commit >= 0 else n
            applied = 0
            with open(dst, "r+b") as out:
                for i in range(merge_end):
                    wal.seek(WAL_HEADER_SZ + i * WAL_FRAME_SZ)
                    fh = wal.read(24)
                    page = wal.read(PAGE_SZ)
                    if len(fh) < 24 or len(page) < PAGE_SZ:
                        break
                    if fh[8:16] != wal_salt:
                        continue
                    pgno = struct.unpack(">I", fh[:4])[0]
                    if pgno == 0:
                        continue
                    pt = decrypt_page(key, page, pgno)
                    if pgno == 1:
                        if pt[:16] != b"SQLite format 3\x00":
                            continue
                    elif pt[0] not in (0, 2, 5, 10, 13):
                        continue
                    out.seek((pgno - 1) * PAGE_SZ)
                    out.write(pt)
                    applied += 1
                out.flush()
                # 合并后页数可能增长：按头部页数与实际文件页数取最大修正
                out.seek(0)
                page1 = out.read(PAGE_SZ)
                hdr_pages = struct.unpack(">I", page1[28:32])[0]
                new_pages = max(hdr_pages, os.path.getsize(dst) // PAGE_SZ)
                if new_pages != hdr_pages:
                    out.seek(28)
                    out.write(struct.pack(">I", new_pages))
                out.flush()
        return applied

    def _build(self, rel: str) -> str:
        """解密主库 + 合并 WAL → 缓存文件（临时文件成功后原子替换）。"""
        src = self._db_path(rel)
        dst = os.path.join(self.workdir, rel.replace(os.sep, "__"))
        os.makedirs(self.workdir, exist_ok=True)
        key = self.keyed[rel]
        tmp = "%s.%d.%x.tmp" % (dst, os.getpid(), threading.get_ident())
        last_error: Optional[BaseException] = None
        for _attempt in range(3):
            try:
                cur_sig = self._sig(rel)
                self._decrypt_file(src, tmp, key)
                wal = self._wal_path(rel)
                if wal:
                    self._merge_wal(tmp, wal, key)
                if not quick_check_ok(tmp):
                    raise RuntimeError("解密结果校验失败")
                # 解密期间源库被 checkpoint 改写则重试，绝不把混合快照写进缓存
                if self._sig(rel) != cur_sig:
                    raise RuntimeError("解密期间源库被改写")
                os.replace(tmp, dst)
                self._signature[rel] = cur_sig
                return dst
            except (OSError, RuntimeError) as e:
                last_error = e
                time.sleep(0.3)
            finally:
                try:
                    if os.path.exists(tmp):
                        os.remove(tmp)
                except OSError:
                    pass
        raise RuntimeError("数据库解密失败(微信正在 checkpoint): %s（%r）" % (rel, last_error))

    def open(self, rel: str) -> "DBHandle":
        """返回该库的只读访问句柄；源库/WAL 签名变化时自动重新解密合并。

        句柄把每次查询都串行到 :class:`DecryptedDB` 的锁上，并按需刷新底层
        连接，因此主线程与监听线程可以共用同一个 reader。调用方不要 close。
        """
        return DBHandle(self, rel)

    def _connection(self, rel: str) -> sqlite3.Connection:
        """（持锁）取当前可用连接；签名变化则重建。"""
        with self._lock:
            if rel in self._conns and self._signature.get(rel) == self._sig(rel):
                return self._conns[rel]
            old = self._conns.pop(rel, None)
            if old is not None:
                try:
                    old.close()
                except sqlite3.Error:
                    pass
            dst = self._build(rel)
            # 连接会被监听线程复用（主线程打开、轮询线程查询）：sqlite 默认
            # 禁止跨线程使用，这里显式放开；并发访问由 _lock 串行化。
            # 普通 connect 而非 file: URI（原因见 quick_check_ok）；只读使用，不写
            conn = sqlite3.connect(dst, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            self._conns[rel] = conn
            return conn

    def close(self) -> None:
        with self._lock:
            for conn in self._conns.values():
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._conns.clear()


class DBHandle:
    """单个库的只读访问句柄：``execute`` 串行化并随源库变化自动换连接。"""

    def __init__(self, owner: "DecryptedDB", rel: str):
        self._owner = owner
        self._rel = rel

    def execute(self, sql: str, params: Tuple = ()) -> "sqlite3.Cursor":
        with self._owner._lock:
            return self._owner._connection(self._rel).execute(sql, params)

    def close(self) -> None:
        """兼容 ``conn.close()`` 调用习惯；真正的连接由 DecryptedDB 管理。"""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ---------------------------------------------------------------------------
# 查询层
# ---------------------------------------------------------------------------
def _msg_type_name(t: int) -> object:
    """消息类型名；兼容微信 4.x 复合类型码（低 32 位才是真实类型）。"""
    if t in MSG_TYPE_NAMES:
        return MSG_TYPE_NAMES[t]
    if isinstance(t, int) and t > 0xFFFF:
        base = t & 0xFFFFFFFF
        if base in MSG_TYPE_NAMES:
            return MSG_TYPE_NAMES[base]
        if (base & 0xFF) in MSG_TYPE_NAMES:
            return MSG_TYPE_NAMES[base & 0xFF]
    return t


def _get_zstd():
    for name in ("zstandard", "zstd"):
        try:
            return __import__(name)
        except ImportError:
            continue
    return None


def _looks_like_text(t: str) -> bool:
    """可打印字符占比够高、控制/未分配字符占比够低才算文本（不要求含中文）。"""
    if not t:
        return False
    bad = printable = 0
    for ch in t:
        if ch in "\n\r\t":
            printable += 1
        elif unicodedata_category(ch) in ("Cc", "Co", "Cs", "Cn"):
            bad += 1
        else:
            printable += 1
    return printable / len(t) >= 0.7 and bad / len(t) <= 0.1


def unicodedata_category(ch: str) -> str:
    import unicodedata
    return unicodedata.category(ch)


def _extract_text_from_blob(content: bytes) -> Optional[str]:
    """从「容器头 + UTF-8 明文 + 填充」格式的 message_content 里剥出文本。"""
    def _try(off: int) -> Optional[str]:
        if off >= len(content):
            return None
        chunk = content[off:]
        if b"\x01\x00" in chunk:
            chunk = chunk.split(b"\x01\x00")[0]
        try:
            t = chunk.decode("utf-8")
        except UnicodeDecodeError:
            return None
        t = re.sub(r"[\x00-\x09\x0b\x0c\x0e-\x1f\x7f]+", "", t).strip()
        return t if t and _looks_like_text(t) else None

    return _try(10) or next(
        (t for off in range(min(16, len(content))) if off != 10 and (t := _try(off))),
        None)


def _row_get(r, key: str, default=None):
    """从 sqlite3.Row 取列，缺列时给默认值（老库/新库列集合有差异）。"""
    try:
        return r[key]
    except (KeyError, IndexError):
        return default


def _image_md5(content) -> Optional[str]:
    """从图片消息的 message_content（zstd 压缩的 XML）里取 md5。

    取不到或不是图片消息时返回 None。解压失败不抛：md5 只是加速定位，
    没有它仍可按 local_id 命名规则找到缓存文件。
    """
    if not isinstance(content, bytes) or not content:
        return None
    if content[:4] == b"\x28\xb5\x2f\xfd":
        zstd = _get_zstd()
        if zstd is None:
            return None
        try:
            content = zstd.ZstdDecompressor().decompress(content, max_output_size=200000)
        except Exception:
            return None
    try:
        text = content.decode("utf-8", "ignore")
    except Exception:
        return None
    m = re.search(r'\bmd5="([0-9a-fA-F]{32})"', text)
    return m.group(1).lower() if m else None


def _packed_md5(packed) -> Optional[str]:
    """从 packed_info_data 取缓存文件名用的 md5。

    微信 4.x 新版把本地缓存文件的名字放在 ``packed_info_data`` 里
    （protobuf：``08 01 10 02 1a 22 22 <32 hex>``），**不是** XML 里的
    ``md5``——两者实测不同，按 XML md5 去找 .dat 会全部落空。
    """
    if not isinstance(packed, bytes) or len(packed) < 32:
        return None
    m = re.search(rb"([0-9a-f]{32})", packed)
    return m.group(1).decode() if m else None


def _decompress_zstd(content: bytes) -> bytes:
    """message_content 若为 zstd 压缩（``28 b5 2f fd``）则解压，否则原样返回。

    缺 zstandard 或解压失败时返回原始字节——调用方按「解不开就当明文」处理，
    不会因此丢消息。
    """
    if not isinstance(content, bytes) or content[:4] != b"\x28\xb5\x2f\xfd":
        return content
    zstd = _get_zstd()
    if zstd is None:
        return content
    try:
        return zstd.ZstdDecompressor().decompress(content, max_output_size=200000)
    except Exception:
        return content


def _xml_attr(text: str, tag: str, name: str) -> Optional[str]:
    """取 XML 里 ``<tag ... name="value" ...>`` 的属性值。"""
    if not text:
        return None
    m = re.search(r"<%s\b[^>]*\b%s=\"([^\"]*)\"" % (re.escape(tag), re.escape(name)), text)
    return m.group(1) if m else None


def _xml_int(text: str, tag: str, name: str) -> Optional[int]:
    """同 :func:`_xml_attr`，但转 int；非数字返回 None。"""
    v = _xml_attr(text, tag, name)
    if v is None:
        return None
    try:
        return int(v)
    except ValueError:
        return None


def parse_image_xml(text: str) -> dict:
    """解析图片消息 XML → ``{length, md5, width, height, aeskey, ...}``。

    ``length`` 是原件字节数（与 ``cdnthumblength`` 缩略图字节数区分）；
    ``md5``/``originsourcemd5`` 是图片内容 md5。解析不出返回空 dict。
    """
    if not text or "<img" not in text:
        return {}
    out: Dict[str, object] = {}
    for key in ("length", "hevc_mid_size", "cdnthumblength",
                "cdnthumbwidth", "cdnthumbheight"):
        v = _xml_int(text, "img", key)
        if v is not None:
            out[key] = v
    for key in ("md5", "originsourcemd5", "aeskey"):
        v = _xml_attr(text, "img", key)
        if v:
            out[key] = v.lower()
    return out


def parse_voice_xml(text: str) -> dict:
    """解析语音消息 XML → ``{length(字节), voicelength(毫秒), voiceformat, ...}``。"""
    if not text or "<voicemsg" not in text:
        return {}
    out: Dict[str, object] = {}
    for key in ("length", "voicelength", "voiceformat", "bufid"):
        v = _xml_int(text, "voicemsg", key)
        if v is not None:
            out[key] = v
    for key in ("aeskey", "voicemd5", "clientmsgid"):
        v = _xml_attr(text, "voicemsg", key)
        if v:
            out[key] = v
    return out


def friendly_content(content: bytes, mtype) -> str:
    """message_content → 可读文本：UTF-8 直解 / zstd 解压 / 剥容器头 / 图片 md5。"""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        if content[:4] == b"\x28\xb5\x2f\xfd":
            zstd = _get_zstd()
            if zstd is not None:
                try:
                    text = zstd.ZstdDecompressor().decompress(
                        content, max_output_size=200000).decode("utf-8", "ignore").strip()
                    if text:
                        return text
                except Exception:
                    pass
            text = _extract_text_from_blob(content)
            if text:
                return text
        if mtype == "图片":
            md5 = re.search(rb'md5="([0-9a-fA-F]{32})"', content)
            if md5:
                return "[图片 md5=%s]" % md5.group(1).decode()
        return "[%s]" % mtype
    cleaned = text.strip()
    if cleaned:
        if b"\x01\x00" in content:
            cleaned = cleaned.split("\x01")[0].strip()
        return cleaned or "[%s]" % mtype
    return "[%s]" % mtype


class MessageReader:
    """消息读取器：会话定位、跨分片合并、发送者解析。"""

    def __init__(self, db: DecryptedDB):
        self.db = db
        self._nick_cache: Optional[Dict[str, str]] = None

    # -- 库定位 -----------------------------------------------------------
    def _message_rels(self) -> List[str]:
        return sorted(
            rel for rel, _ in self.db.db_files
            if re.match(r"^message[\\/]message_\d+\.db$", rel.replace(os.sep, "/")))

    def _by_base(self, base: str) -> Optional[str]:
        for rel, path in self.db.db_files:
            if os.path.basename(path) == base and rel in self.db.keyed:
                return rel
        return None

    # -- 发送者 / 昵称 ------------------------------------------------------
    @staticmethod
    def _shard_label(conn) -> str:
        try:
            row = conn.execute("PRAGMA database_list").fetchone()
            return os.path.basename(row[2] or "") if row and row[2] else ""
        except sqlite3.Error:
            return ""

    @staticmethod
    def _name2id(conn) -> Dict[int, str]:
        try:
            return {int(r[0]): (r[1] or "") for r in conn.execute(
                "SELECT rowid, user_name FROM Name2Id")}
        except sqlite3.Error:
            return {}

    def nickname_map(self, refresh: bool = False) -> Dict[str, str]:
        """username → 备注或昵称（进程内缓存；微信运行期间基本不变）。"""
        if refresh or self._nick_cache is None:
            self._nick_cache = {}
            rel = self._by_base("contact.db")
            if rel:
                try:
                    for u, n, r in self.db.open(rel).execute(
                            "SELECT username, nick_name, remark FROM contact"):
                        self._nick_cache[u] = r or n or u
                except sqlite3.Error:
                    pass
        return self._nick_cache

    def self_info(self) -> Dict[str, str]:
        rel = self._by_base("contact.db")
        if rel:
            try:
                row = self.db.open(rel).execute(
                    "SELECT username, nick_name, remark FROM contact WHERE username=? LIMIT 1",
                    (self.db.account,)).fetchone()
            except sqlite3.Error:
                row = None
            if row:
                return {"username": row[0], "nick_name": row[1], "remark": row[2]}
        return {"username": self.db.account, "nick_name": "", "remark": ""}

    def get_sessions(self, limit: int = 200) -> List[dict]:
        """会话列表（session.db）。"""
        rel = self._by_base("session.db")
        if not rel:
            return []
        try:
            rows = self.db.open(rel).execute(
                "SELECT username, unread_count, summary, last_timestamp, "
                "last_msg_sender, last_sender_display_name FROM SessionTable "
                "WHERE is_hidden=0 ORDER BY sort_timestamp DESC LIMIT ?", (limit,)).fetchall()
        except sqlite3.Error:
            return []
        nicks = self.nickname_map()
        return [{
            "username": r["username"],
            "name": nicks.get(r["username"]) or r["last_sender_display_name"]
            or r["username"],
            "unread": r["unread_count"],
            "summary": r["summary"],
            "last_time": r["last_timestamp"],
        } for r in rows]

    def search_contact(self, keyword: str) -> List[dict]:
        """按昵称/备注/微信号/别名搜索联系人。"""
        rel = self._by_base("contact.db")
        if not rel:
            return []
        try:
            rows = self.db.open(rel).execute(
                "SELECT username, nick_name, remark FROM contact "
                "WHERE nick_name LIKE ? OR remark LIKE ? OR username LIKE ? OR alias LIKE ? "
                "LIMIT 50", ("%" + keyword + "%",) * 4).fetchall()
        except sqlite3.Error:
            return []
        return [{"username": r["username"], "nick_name": r["nick_name"],
                 "remark": r["remark"]} for r in rows]

    def resolve_chat(self, raw: str) -> Optional[str]:
        """把用户输入（username / 昵称 / 备注 / 别名）解析成会话 username。"""
        raw = (raw or "").strip()
        if not raw:
            return None
        if any(raw == s["username"] for s in self.get_sessions(limit=1000)):
            return raw
        hits = self.search_contact(raw)
        exact = [h for h in hits if raw in (h["nick_name"], h["remark"], h["username"])]
        if exact:
            return exact[0]["username"]
        return hits[0]["username"] if hits else None

    def group_name_to_id(self, name: str) -> Optional[str]:
        """群名/备注 → 群 username（xxx@chatroom）。"""
        hits = [h for h in self.search_contact(name)
                if h["username"].endswith("@chatroom")
                and name in (h["nick_name"], h["remark"])]
        return hits[0]["username"] if hits else None

    # -- 消息查询 -----------------------------------------------------------
    def _msg_tables(self, username: str) -> List[Tuple[DBHandle, str]]:
        """该会话消息表所在的全部 (连接, 表名) 命中分片；没命中返回 []。"""
        table = "Msg_" + hashlib.md5(username.encode()).hexdigest()
        found = []
        for rel in self._message_rels():
            if rel not in self.db.keyed:
                continue
            conn = self.db.open(rel)
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                            (table,)).fetchone():
                found.append((conn, table))
        return found

    def _shard_rows(self, tables, where: str = "", params: Tuple = (),
                    order: str = "", per_shard_limit: Optional[int] = None) -> Tuple[List[sqlite3.Row], Dict[str, Dict[int, str]]]:
        """跨分片执行统一 SELECT，返回 (行列表, {分片: {rowid: username}})。

        每行附带 ``shard`` 列：``local_id`` 只在分片内唯一，跨分片会重复。
        """
        limit_sql = " LIMIT %d" % per_shard_limit if per_shard_limit is not None else ""
        rows: List[sqlite3.Row] = []
        maps: Dict[str, Dict[int, str]] = {}
        for conn, table in tables:
            shard = self._shard_label(conn)
            if shard not in maps:
                maps[shard] = self._name2id(conn)
            sql = ("SELECT local_id, local_type, real_sender_id, create_time, "
                   "message_content, source, packed_info_data, compress_content, "
                   "server_id, sort_seq, ? AS shard FROM %s %s %s%s" % (
                       table, where, order, limit_sql))
            rows.extend(conn.execute(sql, (shard,) + params).fetchall())
        return rows, maps

    def _row_to_dict(self, r: sqlite3.Row, maps: Dict[str, Dict[int, str]]) -> dict:
        mtype = _msg_type_name(r["local_type"])
        raw = r["message_content"]
        content = friendly_content(raw, mtype) if isinstance(raw, bytes) else raw
        placeholder = "[%s]" % mtype
        if isinstance(content, str) and not content.strip():
            content = placeholder
        if content == placeholder:
            cc = r["compress_content"]
            if isinstance(cc, bytes) and cc:
                alt = friendly_content(cc, mtype)
                if alt != placeholder:
                    content = alt
        # 图片/语音：把 XML 解析成结构化字段，content 只留一行可读摘要
        media: Dict[str, object] = {}
        if mtype == "图片":
            text = _decompress_zstd(raw) if isinstance(raw, bytes) else b""
            meta = parse_image_xml(text.decode("utf-8", "ignore"))
            cache_md5 = _packed_md5(r["packed_info_data"])
            if cache_md5:
                meta["cache_md5"] = cache_md5
            media = meta
            if meta:
                size = meta.get("length")
                w, h = meta.get("cdnthumbwidth"), meta.get("cdnthumbheight")
                parts = []
                if w and h:
                    parts.append("%s×%s" % (w, h))
                if size:
                    parts.append("%.1f KB" % (size / 1024))
                if meta.get("md5"):
                    parts.append("md5=" + meta["md5"][:8])
                content = "[图片%s]" % (" " + " ".join(parts) if parts else "")
        elif mtype == "语音":
            text = _decompress_zstd(raw) if isinstance(raw, bytes) else b""
            meta = parse_voice_xml(text.decode("utf-8", "ignore"))
            media = meta
            if meta:
                ms = meta.get("voicelength")
                size = meta.get("length")
                content = "[语音%s]" % (
                    " %.1f 秒" % (ms / 1000) if ms else "")
                if size:
                    content = content[:-1] + " %.1f KB]" % (size / 1024)
        sender = ""
        if r["real_sender_id"]:
            try:
                sender = (maps.get(r["shard"]) or {}).get(int(r["real_sender_id"]), "")
            except (TypeError, ValueError):
                sender = ""
        return {
            "local_id": r["local_id"],
            "type": mtype,
            "sender_id": r["real_sender_id"],
            "sender": sender,
            "create_time": r["create_time"],
            "content": content,
            "sort_seq": r["sort_seq"],
            "shard": r["shard"],
            "server_id": _row_get(r, "server_id"),
            "media": media,
            # 缓存文件名用的是 packed_info 里的 md5（4.x 新版），XML md5 仅作兜底
            "md5": media.get("cache_md5") or media.get("md5")
            or _image_md5(r["message_content"]),
        }

    def get_messages(self, username: str, limit: int = 20, offset: int = 0) -> List[dict]:
        """最近消息（跨分片按 sort_seq 合并，降序返回，最近在前）。"""
        limit, offset = int(limit), int(offset)
        if limit <= 0 or offset < 0:
            return []
        tables = self._msg_tables(username)
        if not tables:
            return []
        rows, maps = self._shard_rows(
            tables, order="ORDER BY sort_seq DESC, local_id ASC",
            per_shard_limit=limit + offset)
        rows.sort(key=lambda r: r["sort_seq"], reverse=True)
        return [self._row_to_dict(r, maps) for r in rows[offset:offset + limit]]

    def get_new_messages(self, username: str, since_seq: int = 0, limit: int = 200) -> List[dict]:
        """sort_seq > since_seq 的新消息（升序），供监听轮询。"""
        tables = self._msg_tables(username)
        if not tables:
            return []
        rows, maps = self._shard_rows(
            tables, "WHERE sort_seq > ?", (int(since_seq),),
            "ORDER BY sort_seq ASC, local_id ASC", per_shard_limit=max(0, int(limit)))
        rows.sort(key=lambda r: r["sort_seq"])
        return [self._row_to_dict(r, maps) for r in rows[:max(0, int(limit))]]

    def list_chats(self) -> List[dict]:
        """所有含消息的会话：username、显示名、消息数（按消息数倒序）。"""
        nicks = self.nickname_map()
        counts: Dict[str, int] = {}
        for rel in self._message_rels():
            if rel not in self.db.keyed:
                continue
            conn = self.db.open(rel)
            for (table,) in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"):
                md5 = table[4:]
                try:
                    counts[md5] = counts.get(md5, 0) + conn.execute(
                        "SELECT COUNT(*) FROM %s" % table).fetchone()[0]
                except sqlite3.Error:
                    continue
        by_md5 = {hashlib.md5(u.encode()).hexdigest(): u for u in nicks}
        out = []
        for md5, cnt in counts.items():
            username = by_md5.get(md5, md5)
            out.append({"username": username, "name": nicks.get(username, username),
                        "message_count": cnt})
        out.sort(key=lambda x: -x["message_count"])
        return out

    def export_history(self, username: str, limit: int = 0) -> List[dict]:
        """该会话全部历史（升序）；limit>0 时只取最近 limit 条。"""
        tables = self._msg_tables(username)
        if not tables:
            return []
        if limit > 0:
            recent = self.get_messages(username, limit=limit)
            return list(reversed(recent))
        rows, maps = self._shard_rows(tables)
        rows.sort(key=lambda r: r["sort_seq"])
        return [self._row_to_dict(r, maps) for r in rows]

    def get_message_row(self, username: str, local_id: int,
                        local_type: Optional[int] = None,
                        shard: Optional[str] = None) -> Optional[dict]:
        """按 ``(user, local_id[, shard])`` 回读单条消息；分片内 local_id 会重复，
        跨分片定位时把消息行里的 ``shard`` 一起传回才能锁定。"""
        tables = self._msg_tables(username)
        if shard:
            tables = [(c, t) for c, t in tables
                      if self._shard_label(c) == shard]
        for conn, table in tables:
            sql = ("SELECT local_id, local_type, real_sender_id, create_time, "
                   "message_content, source, packed_info_data, compress_content, "
                   "server_id, sort_seq, ? AS shard FROM %s WHERE local_id=?" % table)
            try:
                rows = conn.execute(sql, (self._shard_label(conn), local_id)).fetchall()
            except sqlite3.Error:
                continue
            for r in rows:
                if local_type is not None and int(r["local_type"]) != int(local_type):
                    continue
                maps = {self._shard_label(conn): self._name2id(conn)}
                return self._row_to_dict(r, maps)
        return None


# ---------------------------------------------------------------------------
# 媒体：图片（msg/attach .dat，V2 加密）与语音（media_*.db VoiceInfo，SILK）
# ---------------------------------------------------------------------------
# 微信 4.x 图片缓存格式（与 wechatauto/media.py 同源）：
#   V2: 07 08 56 32 08 07 | aes_size(4) | xor_size(4) | 0x01 | AES块... | 原样尾部...
#   首块 15 字节起为 AES-ECB 密文，尾部 xor_size 字节按单字节 XOR。
IMG_V1_MAGIC = b"\x07\x08\x05\x56\x02\x05"
IMG_V2_MAGIC = b"\x07\x08\x56\x32\x08\x07"
IMG_FOOTER_MAX = 32
# 各图片格式的 (SOI, EOI)：只有「以 SOI 开头」的明文才允许按 EOI 裁页脚。
# wxgf 是容器格式，不在表里 → 原样返回，绝不能拿 JPEG 的 FFD9 去截它
# （wxgf 内部任意位置都可能出现 FFD9，一旦误截会丢掉绝大部分数据）。
IMG_END_MARK = (
    (b"\xff\xd8", b"\xff\xd9"),                      # JPEG
    (b"\x89PNG\r\n\x1a\n", b"\x49\x45\x4e\x44\xae\x42\x60\x82"),  # PNG
)


def strip_container_footer(plain: bytes) -> Tuple[bytes, int]:
    """按图片结束标记裁掉尾部页脚，返回 (明文, 被裁掉的字节数)。

    与 wechatauto/media.py 同源。三条约束缺一不可：
    - 必须以该格式的 SOI 开头（否则 wxgf 会被误裁）；
    - 已经以 EOI 结尾就不动；
    - EOI 之后剩余不得超过 ``_FOOTER_MAX``（页脚不会很长）。
    """
    for soi, end in IMG_END_MARK:
        if not plain.startswith(soi) or len(plain) <= len(end):
            continue
        if plain.endswith(end):
            return plain, 0
        i = plain.rfind(end)
        if i > 0 and len(plain) - i - len(end) <= IMG_FOOTER_MAX:
            return plain[:i + len(end)], len(plain) - i - len(end)
    return plain, 0


def _jpeg_like(pt: bytes) -> bool:
    """解密结果是否像一张真图片。

    只查前 3 字节会让随机字节大量假阳性（``ff d8 ff`` + 噪声）；真 key 解出的
    JPEG 头必须是 JFIF/Exif，或合法段标记配 ``00`` 长度高字节。与
    wechatauto/media.py 的 ``_jpeg_like`` 同源——**假密钥必须被这一层拦住**，
    否则会静默导出乱码文件。
    """
    if pt[:3] == b"\xff\xd8\xff":
        if pt[3] == 0xE0 and pt[5:10] == b"JFIF\x00":
            return True
        if pt[3] == 0xE1 and pt[5:10] == b"Exif\x00\x00":
            return True
        if pt[3] in (0xE0, 0xE1, 0xE2, 0xDB, 0xC0, 0xC2, 0xDA, 0xEE) and pt[4] == 0:
            return True
        return False
    return pt[:4] in (b"\x89PNG", b"GIF8", b"RIFF", b"wxgf")


def _ffmpeg_exe() -> Optional[str]:
    """定位 ffmpeg：PATH → imageio_ffmpeg（与 media.py 的 _ffmpeg_exe 同源）。"""
    exe = shutil.which("ffmpeg")
    if exe:
        return exe
    try:
        import imageio_ffmpeg
        return imageio_ffmpeg.get_ffmpeg_exe()
    except Exception:
        return None


def _extract_hevc(data: bytes) -> Optional[bytes]:
    """从 wxgf 容器提取 HEVC Annex-B 裸流（自首个 NALU 起始码起）。"""
    start = data.find(b"\x00\x00\x00\x01")
    return data[start:] if start >= 0 else None


def _wxgf_to_jpg(data: bytes) -> Optional[bytes]:
    """用 ffmpeg 把 wxgf 内的 HEVC 裸流转成 jpg；失败返回 None。

    微信 4.x 的聊天图片是 **wxgf 容器**（头 ``wxgf``），不是 JPEG/PNG——解密
    成功也只能得到它，必须抽出 HEVC 裸流再转码才是通用图片。
    """
    exe = _ffmpeg_exe()
    if exe is None:
        return None
    hevc = _extract_hevc(data)
    if not hevc:
        return None
    import subprocess
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "in.hevc")
        dst = os.path.join(td, "out.jpg")
        with open(src, "wb") as f:
            f.write(hevc)
        try:
            r = subprocess.run(
                [exe, "-y", "-v", "error", "-i", src, "-frames:v", "1", dst],
                capture_output=True, timeout=30)
        except Exception:
            return None
        if r.returncode != 0:
            return None
        try:
            with open(dst, "rb") as f:
                out = f.read()
        except OSError:
            return None
        return out if out[:3] == b"\xff\xd8\xff" else None


def _find_silkdec() -> Optional[str]:
    """定位 silkdec：环境变量 → 仓库内 wechatauto/bin/silkdec.exe → PATH。

    与 media.py 的 _find_silkdec 同源；这是 Windows 上的解码路径，
    macOS/Linux 走 pilk（见 silk_to_wav）。
    """
    env = os.environ.get("WECHATAUTO_SILKDEC")
    if env and os.path.isfile(env):
        return env
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    bundled = os.path.join(root, "wechatauto", "bin", "silkdec.exe")
    if os.path.isfile(bundled):
        return bundled
    return shutil.which("silkdec") or shutil.which("silkdec.exe")


def _strip_silk_header(data: bytes) -> bytes:
    """去掉微信的 1 字节封装头（``\x02#!SILK_V3`` → ``#!SILK_V3``）。

    微信 VoiceInfo 落盘的 SILK 比 Skype 标准多一个 ``\x02`` 前缀，解码器
    （pilk / silkdec）都只认标准头。
    """
    if data[:1] == b"\x02" and data[1:10] == b"#!SILK_V3":
        return data[1:]
    return data


def silk_to_wav(silk_path: str, wav_path: Optional[str] = None,
                rate: int = 24000) -> Optional[str]:
    """SILK → WAV（16bit 单声道）。成功返回 wav 路径，失败返回 None。

    优先用 pilk（纯 Python 绑定，macOS/Linux/Windows 都能装），不可用时回退
    仓库自带的 ``silkdec.exe``（仅 Windows）。**ffmpeg 解不了裸 .silk 流**
    （其 SILK 解码器只用于容器内引用），所以这里必须用专用解码器。
    """
    wav_path = wav_path or os.path.splitext(silk_path)[0] + ".wav"
    data = _strip_silk_header(open(silk_path, "rb").read())

    # ── 路径 1：pilk ──
    try:
        import pilk
        fd, tmp = tempfile.mkstemp(suffix=".silk")
        os.close(fd)
        try:
            with open(tmp, "wb") as f:
                f.write(data)
            pilk.silk_to_wav(tmp, wav_path, rate)
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
        if os.path.exists(wav_path) and os.path.getsize(wav_path) > 44:
            return wav_path
    except ImportError:
        pass
    except Exception:
        pass

    # ── 路径 2：silkdec.exe（Windows）──
    exe = _find_silkdec()
    if not exe:
        return None
    import subprocess
    import wave as _wave
    fd, pcm_path = tempfile.mkstemp(suffix=".pcm")
    os.close(fd)
    fd, tmp = tempfile.mkstemp(suffix=".silk")
    os.close(fd)
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        proc = subprocess.run([exe, tmp, pcm_path, str(rate)],
                              capture_output=True, timeout=60)
        if proc.returncode != 0 or not os.path.exists(pcm_path) \
                or os.path.getsize(pcm_path) == 0:
            return None
        with open(pcm_path, "rb") as f:
            pcm = f.read()
        with _wave.open(wav_path, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(rate)
            wf.writeframes(pcm)
        return wav_path
    except Exception:
        return None
    finally:
        for path in (pcm_path, tmp):
            try:
                os.remove(path)
            except OSError:
                pass


class MediaKeyUnavailable(RuntimeError):
    """缺少图片 AES 密钥（需从 Weixin.exe 内存提取 cfgDword 派生）。"""


class MediaReader:
    """读取本地已缓存的图片 / 语音。

    图片密钥来源（按优先级）：

    1. ``--image-key`` / ``image_keys.json`` 里持久化的 AES key；
    2. ``cfgDword`` 派生：``AES = MD5(str(cfg)+wxid)[:16]``，``XOR = cfg & 0xFF``
       （cfgDword 需从 Weixin.exe 内存提取，见 extract_keys.py）；
    3. 缺 AES key 时**缩略图仍可解**：XOR key 可从 ``_t.dat`` 尾部 ``FF D9``
       反推（不依赖进程内存），但 V2 首块是 AES 密文，没有 key 就只能拿到
       尾部明文部分——所以完整图仍需 AES key。

    语音：``media_*.db`` 的 ``VoiceInfo.voice_data`` 是 SILK 明文，与密钥无关。
    """

    def __init__(self, reader: "MessageReader", image_key: Optional[str] = None,
                 xor_key: Optional[int] = None, cfg_dword: Optional[int] = None,
                 image_digest: Optional[str] = None):
        self.reader = reader
        self.db = reader.db
        self._image_key = image_key
        self._xor_key = xor_key
        self._cfg_dword = cfg_dword
        self._image_digest = image_digest
        self._key_store = os.path.join(self.db.workdir, "image_keys.json")
        self._probe: Optional[bytes] = None
        self._load_persisted()

    # -- 密钥 ---------------------------------------------------------------
    @property
    def cfg_dword(self) -> Optional[int]:
        return self._cfg_dword

    @property
    def image_digest(self) -> Optional[str]:
        return self._image_digest

    def probe(self) -> bytes:
        """取一张真实 V2 图片的首块密文，作为密钥反测试样（与 media.py 同源）。"""
        if self._probe is not None:
            return self._probe
        base = os.path.join(self.db.account_dir, "msg", "attach")
        for path in glob.glob(os.path.join(base, "*", "*", "Img", "*.dat")):
            try:
                with open(path, "rb") as f:
                    head = f.read(32)
            except OSError:
                continue
            if head[:6] == IMG_V2_MAGIC and len(head) >= 31:
                self._probe = head[15:31]
                return self._probe
        self._probe = b""
        return self._probe

    def any_dat_path(self) -> Optional[str]:
        """任意一张本地 .dat 的路径，用于从缩略图尾部反推 XOR key。"""
        base = os.path.join(self.db.account_dir, "msg", "attach")
        for path in glob.glob(os.path.join(base, "*", "*", "Img", "*_t.dat")):
            return path
        for path in glob.glob(os.path.join(base, "*", "*", "Img", "*.dat")):
            return path
        return None

    def validate_key(self, aes_key: str) -> bool:
        """用真实密文首块验证 AES key：解出来必须是 JPEG/PNG 等合法图片头。"""
        probe = self.probe()
        if not probe:
            return False
        try:
            key = aes_key.encode() if len(aes_key) == 16 else bytes.fromhex(aes_key)
            dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
            return _jpeg_like(dec.update(probe) + dec.finalize())
        except Exception:
            return False

    def _load_persisted(self) -> None:
        try:
            with open(self._key_store, "r", encoding="utf-8") as f:
                saved = json.load(f)
        except (OSError, ValueError, json.JSONDecodeError):
            return
        entry = saved.get(self.db.account)
        if isinstance(entry, dict):
            key = entry.get("key")
            # 缓存 key 也必须过探针校验：存错一次（例如用了错误的 cfgDword 派生）
            # 就会一直用错下去，且症状是"长度对但图是乱的"，极难察觉。
            if key and not self._image_key and self.validate_key(key):
                self._image_key = key
                xor = entry.get("xor")
                if isinstance(xor, int) and self._xor_key is None:
                    self._xor_key = xor
        elif isinstance(entry, str) and not self._image_key:
            if self.validate_key(entry):
                self._image_key = entry

    def persist(self) -> None:
        if not self._image_key:
            return
        try:
            with open(self._key_store, "r", encoding="utf-8") as f:
                saved = json.load(f)
        except (OSError, ValueError, json.JSONDecodeError):
            saved = {}
        saved[self.db.account] = {"key": self._image_key,
                                  "xor": int(self._xor_key or 0)}
        try:
            os.makedirs(os.path.dirname(self._key_store), exist_ok=True)
            with open(self._key_store, "w", encoding="utf-8") as f:
                json.dump(saved, f, indent=2)
        except OSError:
            pass

    def derive_from_cfg(self, cfg_dword: int) -> Tuple[str, int]:
        """cfgDword → (AES key, XOR key)，与 MediaDownloader.derive_image_keys 一致。"""
        wxid = self.db.account
        self._cfg_dword = cfg_dword
        return (hashlib.md5(("%d%s" % (cfg_dword, wxid)).encode()).hexdigest()[:16],
                cfg_dword & 0xFF)

    @staticmethod
    def _xor_key_from_thumb(path: str) -> Optional[int]:
        """从缩略图尾部 ``FF D9`` 反推单字节 XOR（不需要进程内存）。"""
        try:
            with open(path, "rb") as f:
                f.seek(0, 2)
                back = min(f.tell(), 2 + IMG_FOOTER_MAX)
                f.seek(-back, 2)
                tail = f.read()
        except OSError:
            return None
        for off in range(len(tail) - 1):
            key = tail[-2 - off] ^ 0xFF
            if tail[-1 - off] ^ key == 0xD9:
                return key
        return None

    def resolve_xor_key(self, dat_path: Optional[str] = None) -> int:
        """单字节 XOR 密钥：显式 → 缩略图尾部统计 → cfgDword → 0x88。

        与 media.py 的 ``_install_xor_key`` 有一处**有意的顺序差异**：那边 cfgDword
        优先，因为它来自 ``extract_image_key_seed`` 的可靠单例链；这里的 cfgDword
        可能是内存扫描撞到的错误候选（实测 ``263150775`` 派生的 AES key 就验证
        不过），所以先用**纯文件**的缩略图统计，cfgDword 只作回退。
        """
        if self._xor_key is not None:
            return self._xor_key
        if dat_path:
            for cand in (dat_path[:-4] + "_t.dat", dat_path[:-4] + "_h.dat", dat_path):
                if os.path.exists(cand):
                    k = self._xor_key_from_thumb(cand)
                    if k is not None:
                        self._xor_key = k
                        return self._xor_key
        if self._cfg_dword:
            self._xor_key = self._cfg_dword & 0xFF
            return self._xor_key
        if dat_path:
            for cand in (dat_path[:-4] + "_t.dat", dat_path[:-4] + "_h.dat", dat_path):
                if os.path.exists(cand):
                    k = self._xor_key_from_thumb(cand)
                    if k is not None:
                        self._xor_key = k
                        return k
        self._xor_key = 0x88
        return self._xor_key

    # -- 图片定位 -----------------------------------------------------------
    @staticmethod
    def _chat_md5(user: str) -> str:
        return hashlib.md5(user.encode()).hexdigest()

    def _attach_dir(self, user: str) -> Optional[str]:
        base = os.path.join(self.db.account_dir, "msg", "attach", self._chat_md5(user))
        return base if os.path.isdir(base) else None

    def find_image(self, user: str, md5: str, local_id: Optional[int] = None) -> Dict[str, str]:
        """定位该图在本机的各档副本：``{tier: path}``。

        兼容两种命名：老版 ``<md5>.dat`` / ``<md5>_t.dat``；微信 4.x 新版按
        ``<local_id>_<create_time>.dat`` 命名（md5 不再出现在文件名里）。
        """
        base = self._attach_dir(user)
        if not base:
            return {}
        want = {}
        if md5:
            want.update({md5 + "_h.dat": "original", md5 + ".dat": "mid",
                         md5 + "_t.dat": "thumb"})
        out: Dict[str, str] = {}
        # 第一趟：md5 命名（权威），4.x 新版与老版都以它为准
        for root, _, files in os.walk(base):
            for f in files:
                tier = want.get(f)
                if tier and tier not in out:
                    out[tier] = os.path.join(root, f)
        # 第二趟：<local_id>_<create_time> 命名只补缺，不覆盖 md5 命中的档位
        if local_id is not None:
            for root, _, files in os.walk(base):
                for f in files:
                    m = re.match(r"^(\d+)_(\d+)(_t|_h)?\.dat$", f)
                    if not m or int(m.group(1)) != int(local_id):
                        continue
                    suffix = m.group(3) or ""
                    tier = {"_t": "thumb", "_h": "original"}.get(suffix, "mid")
                    out.setdefault(tier, os.path.join(root, f))
        return out

    # -- 图片解密 -----------------------------------------------------------
    def _decrypt_v2(self, data: bytes, dat_path: str) -> bytes:
        if len(data) < 31:
            raise ValueError("V2 图片密文首块不完整: %s" % dat_path)
        aes_size, xor_size = struct.unpack_from("<LL", data, 6)
        xor_key = self.resolve_xor_key(dat_path)
        aes_key = self._image_key
        if aes_key is None:
            raise MediaKeyUnavailable(
                "无法获取图片 AES 密钥：请用 --image-key 传入，或从微信进程"
                "提取 cfgDword 后用 --cfg-dword 派生（见 tools/extract_keys.py）。")
        # 与 media.py 的 aligned_aes_block_size 完全一致：aes_size 已是 16 的倍数时
        # 仍要 +16（PKCS7 补了一整块）。写成 (aes_size+15)//16*16 会少算 16 字节，
        # 导致 raw 段长度为 0、整段 XOR 数据错位 —— 解出来长度恰好对但内容全乱。
        aes_blk = (aes_size + (16 - aes_size % 16) if aes_size % 16
                   else aes_size + 16)
        off = 15
        aes_data = data[off: off + aes_blk]
        off += aes_blk
        raw_data = data[off: len(data) - xor_size]
        xor_data = data[len(data) - xor_size:]
        key = aes_key.encode() if len(aes_key) == 16 else bytes.fromhex(aes_key)
        dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        pt = dec.update(aes_data) + dec.finalize()
        pad = pt[-1] if pt else 0
        if 1 <= pad <= 16 and all(b == pad for b in pt[-pad:]):
            pt = pt[:-pad]
        out = pt + raw_data + bytes(b ^ (xor_key & 0xFF) for b in xor_data)
        # 假密钥/错密钥在这里拦住：解出来必须是真图片头，否则宁可报错，
        # 也不能把乱码当图片写盘（那会让下游误以为"导出成功"）。
        if not _jpeg_like(out):
            raise MediaKeyUnavailable(
                "解密结果不是有效图片（密钥不匹配）: %s" % os.path.basename(dat_path))
        # 只对 JPEG/PNG 按结束标记裁页脚；wxgf 原样返回（内部可能含 FFD9）
        out, _footer = strip_container_footer(out)
        return out

    def decrypt_image(self, dat_path: str) -> bytes:
        """解密单个 .dat → 图片字节；自动识别 V1/V2/纯异或。"""
        with open(dat_path, "rb") as f:
            data = f.read()
        if not data:
            raise ValueError("空文件: %s" % dat_path)
        magic = data[:6]
        if magic == IMG_V2_MAGIC:
            return self._decrypt_v2(data, dat_path)
        if magic == IMG_V1_MAGIC:
            xor_key = self.resolve_xor_key(dat_path)
            out = bytes(b ^ (xor_key & 0xFF) for b in data[22:])
            if not _jpeg_like(out):
                raise MediaKeyUnavailable(
                    "解密结果不是有效图片（密钥不匹配）: %s" % os.path.basename(dat_path))
            return out
        for cand in (0x88, 0x30, 0xFF, 0xE9):
            out = bytes(b ^ cand for b in data)
            if out[:3] == b"\xff\xd8\xff" or out[:4] == b"\x89PNG":
                return out
        raise ValueError("无法识别的图片加密格式: %s" % dat_path)

    # -- 导出 ---------------------------------------------------------------
    def save_image(self, user: str, md5: str, local_id: Optional[int] = None,
                   out_dir: Optional[str] = None, prefer: str = "original") -> Optional[str]:
        """把该图解密并写到 out_dir，返回路径；本机没有副本/解不开时返回 None。"""
        files = self.find_image(user, md5, local_id)
        if not files:
            return None
        order = [prefer] + [t for t in ("original", "mid", "thumb") if t != prefer]
        for tier in order:
            path = files.get(tier)
            if not path:
                continue
            try:
                data = self.decrypt_image(path)
            except (MediaKeyUnavailable, ValueError) as e:
                log("图片 %s 解密失败（%s）：%s" % (tier, os.path.basename(path), e))
                continue
            ext = ".jpg"
            if data[:4] == b"\x89PNG":
                ext = ".png"
            elif data[:4] == b"GIF8":
                ext = ".gif"
            elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
                ext = ".webp"
            elif data[:4] == b"wxgf":
                # 微信 4.x 聊天图片是 wxgf 容器（内含 HEVC），必须转码成 JPEG
                jpg = _wxgf_to_jpg(data)
                if jpg:
                    data, ext = jpg, ".jpg"
                else:
                    log("图片 %s 是 wxgf 格式，但找不到 ffmpeg 无法转码"
                        "（安装 ffmpeg 后重试）" % os.path.basename(path))
                    continue
            stem = "%s_%s_%s" % (user, local_id if local_id is not None else (md5 or "")[:8],
                                 tier)
            out = os.path.join(out_dir or os.path.join(
                os.path.expanduser("~"), "Documents", "wechatauto_media"),
                stem + ext)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, "wb") as f:
                f.write(data)
            return out
        return None

    # -- 语音 ---------------------------------------------------------------
    def _media_conns(self):
        for rel, _ in self.db.db_files:
            if os.path.basename(rel).startswith("media_") and rel in self.db.keyed:
                yield rel, self.db.open(rel)

    def voice_status(self, user: str, local_id: int) -> dict:
        """该条语音的音频是否在本地：``{ok, size, reason}``。"""
        row = self.reader.get_message_row(user, local_id, local_type=34)
        if not row:
            return {"ok": False, "size": 0, "reason": "message_not_found"}
        svr = str(row.get("server_id") or "")
        if not svr or svr == "0":
            return {"ok": False, "size": 0, "reason": "no_server_id"}
        for _rel, conn in self._media_conns():
            try:
                cid = conn.execute(
                    "SELECT rowid FROM Name2Id WHERE user_name=?", (user,)).fetchone()
                if not cid:
                    continue
                v = conn.execute(
                    "SELECT length(voice_data) FROM VoiceInfo "
                    "WHERE chat_name_id=? AND svr_id=? ORDER BY create_time DESC LIMIT 1",
                    (cid[0], svr)).fetchone()
                if v and v[0]:
                    return {"ok": True, "size": int(v[0]), "reason": "ok"}
            except sqlite3.Error:
                continue
        return {"ok": False, "size": 0, "reason": "audio_not_downloaded"}

    def save_voice(self, user: str, local_id: int,
                   out_dir: Optional[str] = None, to_wav: bool = False) -> Optional[str]:
        """导出该条语音：默认 .silk（SILK 明文，无需密钥）；``to_wav=True`` 时转 WAV。

        转换需要解码器：pilk（推荐，跨平台）或仓库内 ``silkdec.exe``（仅 Windows）。
        解码器不可用时**保留 .silk 并返回它**，不会静默丢文件。
        """
        row = self.reader.get_message_row(user, local_id, local_type=34)
        if not row or not row.get("server_id"):
            return None
        svr = str(row["server_id"])
        for _rel, conn in self._media_conns():
            try:
                cid = conn.execute(
                    "SELECT rowid FROM Name2Id WHERE user_name=?", (user,)).fetchone()
                if not cid:
                    continue
                v = conn.execute(
                    "SELECT voice_data FROM VoiceInfo WHERE chat_name_id=? AND svr_id=? "
                    "ORDER BY create_time DESC LIMIT 1", (cid[0], svr)).fetchone()
            except sqlite3.Error:
                continue
            if v and v[0]:
                out = os.path.join(out_dir or os.path.join(
                    os.path.expanduser("~"), "Documents", "wechatauto_media"),
                    "%s_%s.silk" % (user, local_id))
                os.makedirs(os.path.dirname(out), exist_ok=True)
                with open(out, "wb") as f:
                    f.write(v[0])
                if to_wav:
                    wav = silk_to_wav(out)
                    if wav:
                        return wav
                    log("语音 %s 转 WAV 失败（缺 pilk / silkdec），保留 .silk" % local_id)
                return out
        return None


# ---------------------------------------------------------------------------
# 监听器：sort_seq 水位 + 后台轮询
# ---------------------------------------------------------------------------
class Listener:
    """新消息轮询监听器（只读）。用法::

        lst = Listener(reader, interval=1.0)
        lst.add_listener("filehelper", on_msg)   # 或 lst.add_all(on_msg)
        lst.start(); ...; lst.stop()

    回调在后台线程执行：每个会话一条串行工作线程（会话内保序、会话间并行），
    轮询线程不会被慢回调阻塞。水位（每会话已处理的最大 sort_seq）按会话持久化
    到 JSON，重启不重复推送；回调失败按 max_retries 重试，耗尽后也推进水位
    （已记录到日志），避免一条坏消息永久阻塞该会话。
    """

    def __init__(self, reader: MessageReader, interval: float = 1.0,
                 watermark: Optional[Dict[str, int]] = None,
                 watermark_file: Optional[str] = None, max_retries: int = 3,
                 retry_delay: float = 1.0, persist_interval: float = 1.0):
        self.reader = reader
        self.interval = max(0.05, float(interval))
        self.max_retries = max(0, int(max_retries))
        self.retry_delay = max(0.0, float(retry_delay))
        self.persist_interval = max(0.0, float(persist_interval))
        self.watermark_file = watermark_file or os.path.join(
            reader.db.workdir, "listener_watermark.json")
        self._watermark: Dict[str, int] = dict(watermark or {})
        if self.watermark_file and os.path.exists(self.watermark_file):
            try:
                with open(self.watermark_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    for k, v in loaded.items():
                        try:
                            self._watermark[k] = max(self._watermark.get(k, 0), int(v))
                        except (TypeError, ValueError):
                            continue
            except (OSError, json.JSONDecodeError):
                pass
        self._callbacks: Dict[str, List[Callable[[dict, "Listener"], None]]] = {}
        self._all_callback: Optional[Callable[[dict, "Listener"], None]] = None
        self._discover = False
        self._baseline = 0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._workers: Dict[str, "queue.Queue"] = {}
        self._worker_threads: Dict[str, threading.Thread] = {}
        self._wlock = threading.Lock()
        self._wm_lock = threading.Lock()
        self._last_persist = 0.0

    def _save_watermark(self, force: bool = False) -> None:
        """水位原子落盘（默认按 persist_interval 节流；force=True 立即写）。"""
        if not self.watermark_file:
            return
        now = time.time()
        if not force and now - self._last_persist < self.persist_interval:
            return
        with self._wm_lock:
            payload = dict(self._watermark)
            self._last_persist = now
        try:
            os.makedirs(os.path.dirname(self.watermark_file), exist_ok=True)
            tmp = self.watermark_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=0)
            os.replace(tmp, self.watermark_file)
        except OSError:
            pass

    def _commit(self, username: str, seq: int) -> None:
        """回调确认后单调推进该会话水位并落盘。"""
        with self._wm_lock:
            if int(seq) <= self._watermark.get(username, 0):
                return
            self._watermark[username] = int(seq)
        self._save_watermark()

    def add_listener(self, username: str, callback: Callable[[dict, "Listener"], None]) -> None:
        """注册单会话回调：callback(msg, listener)。基线取该会话当前最新 sort_seq。"""
        self._callbacks.setdefault(username, []).append(callback)
        if username not in self._watermark:
            msgs = self.reader.get_messages(username, limit=1)
            self._watermark[username] = int(msgs[0]["sort_seq"]) if msgs else 0

    def add_all(self, callback: Callable[[dict, "Listener"], None], discover: bool = True) -> None:
        """注册全局回调：监听所有会话；discover=True 时轮询中自动发现新会话。

        新会话的水位基线取当前所有会话最新 sort_seq 的最大值：设为 0 会让刚
        上浮的老会话重放全部历史，用全局基线则其后的第一条新消息仍会触发。
        """
        self._all_callback = callback
        self._discover = discover
        baseline = 0
        sessions = self.reader.get_sessions(limit=500)
        for s in sessions:
            try:
                msgs = self.reader.get_messages(s["username"], limit=1)
                if msgs:
                    baseline = max(baseline, int(msgs[0]["sort_seq"]))
            except Exception:
                pass
        self._baseline = baseline
        for s in sessions:
            self._attach(s["username"], callback, baseline)

    def _attach(self, username: str, callback, baseline: int) -> None:
        """把全局回调挂到会话上（同一回调只挂一次；已有更高水位时不回退）。"""
        cbs = self._callbacks.setdefault(username, [])
        if callback in cbs:
            return
        cbs.append(callback)
        self._watermark[username] = max(self._watermark.get(username, 0), baseline)

    def watermark(self) -> Dict[str, int]:
        """当前各会话水位（只读副本）。"""
        with self._wm_lock:
            return dict(self._watermark)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="wxreader-listener", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        with self._wlock:
            workers = list(self._workers.items())
            threads = list(self._worker_threads.values())
        for _u, q in workers:
            q.put(None)
        for t in threads:
            t.join(timeout=5)
        self._save_watermark(force=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self._poll_once()
            except Exception as e:  # 单次轮询失败不终止监听
                log("轮询异常：%r" % e)
            self._save_watermark()
            self._stop.wait(self.interval)

    def _poll_once(self) -> None:
        if self._discover and self._all_callback is not None:
            try:
                for s in self.reader.get_sessions(limit=500):
                    self._attach(s["username"], self._all_callback, self._baseline)
            except Exception:
                pass
        for username in list(self._callbacks):
            # 起读点 = 已确认水位；回调成功前不推进水位，故不会重复分派
            since = self._watermark.get(username, 0)
            try:
                msgs = self.reader.get_new_messages(username, since_seq=since)
            except Exception as e:
                log("读取 %s 失败：%r" % (username, e))
                continue
            if not msgs:
                continue
            cbs = tuple(self._callbacks[username])
            with self._wlock:
                q = self._workers.get(username)
                if q is None:
                    q = queue.Queue()
                    self._workers[username] = q
                    t = threading.Thread(target=self._worker, args=(username, q),
                                         name="wxreader-%s" % username, daemon=True)
                    self._worker_threads[username] = t
                    t.start()
            for m in msgs:
                q.put((m, cbs))

    def _worker(self, username: str, q: "queue.Queue") -> None:
        """某会话的串行工作线程：按序执行回调，完成后推进水位。"""
        while True:
            task = q.get()
            if task is None:
                break
            m, cbs = task
            m["username"] = username
            for attempt in range(self.max_retries + 1):
                try:
                    for cb in cbs:
                        cb(m, self)
                    break
                except Exception as e:
                    if attempt >= self.max_retries:
                        log("回调失败（%d 次后放弃）user=%s seq=%s：%r"
                            % (attempt + 1, username, m.get("sort_seq"), e))
                    else:
                        time.sleep(self.retry_delay)
            self._commit(username, int(m.get("sort_seq") or 0))
        with self._wlock:
            self._workers.pop(username, None)
            self._worker_threads.pop(username, None)


# ---------------------------------------------------------------------------
# 命令行
# ---------------------------------------------------------------------------
def _fmt_time(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _print_message(reader: MessageReader, m: dict, chat: str = "") -> None:
    nicks = reader.nickname_map()
    sender = "我" if m["sender"] == reader.db.account else nicks.get(m["sender"], m["sender"] or "?")
    content = str(m["content"]).replace("\n", " ")
    prefix = "%s | " % chat if chat else ""
    print("[%s] %s%s [%s] %s" % (_fmt_time(m["create_time"]), prefix, sender, m["type"], content),
          flush=True)


def _export_json(reader: MessageReader, username: str, out_path: str, limit: int) -> int:
    msgs = reader.export_history(username, limit=limit or 0)
    nicks = reader.nickname_map()
    for m in msgs:
        m["sender_name"] = ("我" if m["sender"] == reader.db.account
                            else nicks.get(m["sender"], m["sender"]))
        m["time"] = _fmt_time(m["create_time"])
    data = {"chat": username, "count": len(msgs), "messages": msgs}
    try:
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except OSError as e:
        log("写入 %s 失败：%r" % (out_path, e))
        return 0
    log("已导出 %d 条消息 → %s" % (len(msgs), out_path))
    return len(msgs)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="微信 4.x 数据库消息读取/监听（独立脚本，需先用 extract_keys.py 提取密钥）")
    p.add_argument("chats", nargs="*", help="会话：username / 昵称 / 备注 / 群名（可多个）")
    p.add_argument("--db-dir", help="微信数据目录（含各账号目录的父目录），默认自动探测")
    p.add_argument("--account", help="账号目录名（多账号时指定）")
    p.add_argument("--keys", help="keys.json 路径（extract_keys.py --out/--write-cache 产出）")
    p.add_argument("--limit", type=int, default=20, help="读取最近 N 条（默认 20）")
    p.add_argument("--offset", type=int, default=0, help="跳过最近 N 条")
    p.add_argument("--list-sessions", action="store_true", help="列出会话后退出")
    p.add_argument("--list-chats", action="store_true", help="列出所有含消息的会话（含消息数）")
    p.add_argument("--watch", action="store_true", help="监听模式：持续输出新消息")
    p.add_argument("--all", action="store_true", help="监听全部会话（自动发现新会话）")
    p.add_argument("--interval", type=float, default=1.0, help="监听轮询间隔秒（默认 1.0）")
    p.add_argument("--export", metavar="FILE", help="把会话历史导出为 JSON 后退出")
    p.add_argument("--media", action="store_true",
                   help="导出会话里的图片/语音到 --out-dir（需本机已有缓存）")
    p.add_argument("--media-limit", type=int, default=50,
                   help="--media 时最多处理多少条媒体消息（默认 50）")
    p.add_argument("--out-dir", metavar="DIR",
                   help="媒体输出目录（默认 ~/Documents/wechatauto_media）")
    p.add_argument("--voice-to-wav", action="store_true",
                   help="语音转成 WAV（需 pilk 或 silkdec；否则保留 .silk）")
    p.add_argument("--image-key", help="图片 AES key（16 位 hex 或 16 字符）")
    p.add_argument("--cfg-dword", type=int,
                   help="cfgDword：有它即可派生图片 AES/XOR key（见 extract_keys.py）")
    p.add_argument("--no-color", action="store_true", help=argparse.SUPPRESS)
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if Cipher is None:
        log("缺少依赖 cryptography：pip install cryptography")
        return 2

    db_dir = args.db_dir or auto_detect_db_dir()
    if not db_dir or not find_account_dirs(db_dir):
        log("未找到微信数据库目录，请用 --db-dir 指定（如 D:\\xwechat_files）")
        return 2
    account_dir = None
    if args.account:
        for d in find_account_dirs(db_dir):
            if os.path.basename(d) == args.account:
                account_dir = d
                break
        if not account_dir:
            log("数据目录下不存在账号 %r" % args.account)
            return 2
    else:
        account_dir = _latest_account(db_dir)
    try:
        keys = load_keys(args.keys, os.path.basename(account_dir.rstrip("\\/")))
    except RuntimeError as e:
        log(str(e))
        return 2
    if not keys:
        log("未找到 keys.json。请先运行：python tools/extract_keys.py --write-cache")
        return 2

    try:
        ddb = DecryptedDB(account_dir, keys)
    except OSError as e:
        log("读取数据库目录失败：%r" % e)
        return 2
    if not ddb.keyed:
        log("keys.json 里的密钥与账号 %s 的任何库都不匹配（可能提取时登录的是别的账号）"
            % ddb.account)
        return 2
    log("账号 %s：%d/%d 个库可用" % (ddb.account, len(ddb.keyed), len(ddb.db_files)))
    reader = MessageReader(ddb)

    try:
        if args.list_sessions:
            sessions = reader.get_sessions(limit=200)
            print("\n会话列表（%d 个）：" % len(sessions))
            for s in sessions:
                unread = " [未读 %d]" % s["unread"] if s["unread"] else ""
                print("  %-34s %-16s %s%s  %s" % (
                    s["username"], s["name"], _fmt_time(s["last_time"]), unread,
                    (s["summary"] or "")[:40]))
            return 0
        if args.list_chats:
            chats = reader.list_chats()
            print("\n含消息的会话（%d 个）：" % len(chats))
            for c in chats:
                print("  %-34s %-16s %d 条" % (c["username"], c["name"], c["message_count"]))
            return 0

        if args.all:
            lst = Listener(reader, interval=args.interval)

            def on_all(m: dict, _lst: Listener) -> None:
                _print_message(reader, m, chat=m.get("username", ""))
            lst.add_all(on_all, discover=True)
            log("监听全部会话（Ctrl+C 停止）...")
            return _run_watch(lst, ddb)

        if not args.chats:
            log("请指定会话（username/昵称/备注/群名），或使用 --list-sessions / --list-chats / --watch --all")
            return 2
        usernames = []
        for raw in args.chats:
            got = reader.resolve_chat(raw)
            if not got:
                log("未找到会话：%r（用 --list-sessions 查看可用会话）" % raw)
                return 2
            if got != raw:
                log("「%s」→ %s" % (raw, got))
            usernames.append(got)

        if args.export:
            total = 0
            for u in usernames:
                out = args.export
                if len(usernames) > 1:
                    stem, ext = os.path.splitext(out)
                    out = "%s_%s%s" % (stem, u.replace("@", "_"), ext)
                total += _export_json(reader, u, out, args.limit)
            return 0 if total else 2

        if args.watch:
            lst = Listener(reader, interval=args.interval)

            def make_cb(chat: str):
                def on_msg(m: dict, _lst: Listener) -> None:
                    _print_message(reader, m, chat=chat)
                return on_msg
            for u in usernames:
                lst.add_listener(u, make_cb(nicks_name(reader, u)))
                log("监听：%s" % u)
            log("开始监听（Ctrl+C 停止）...")
            return _run_watch(lst, ddb)

        if args.media:
            return _export_media(reader, usernames, args)

        for u in usernames:
            msgs = reader.get_messages(u, limit=args.limit, offset=args.offset)
            name = nicks_name(reader, u)
            print("\n最近消息：%s (%s)  共 %d 条" % (name, u, len(msgs)))
            for m in reversed(msgs):
                _print_message(reader, m)
        ddb.close()
        return 0
    finally:
        try:
            ddb.close()
        except Exception:
            pass


def _load_image_seed(ddb: "DecryptedDB", args) -> Dict[str, object]:
    """取图片密钥种子：``--cfg-dword`` 覆盖 keys.json 里的 ``__image_seed__``。"""
    seed: Dict[str, object] = {}
    raw = ddb.keys.get(_IMAGE_SEED_KEY) if hasattr(ddb, "keys") else None
    if raw:
        try:
            loaded = json.loads(raw.decode("utf-8"))
            if isinstance(loaded, dict):
                seed.update(loaded)
        except (ValueError, UnicodeDecodeError):
            pass
    if args.cfg_dword is not None:
        seed["cfg_dword"] = args.cfg_dword
    return seed


def _resolve_image_key(media: "MediaReader", args) -> bool:
    """解析图片 AES key，**每个候选都用真实密文探针验证**。

    优先级与 wechatauto/media.py 的 ``_derive_cfg_key`` 一致：

    1. ``--image-key`` 显式注入；
    2. ``image_digest`` 前 16 字符（4.2.0.53+：摘要本身就是 ASCII AES key）；
    3. ``cfgDword`` 派生 ``MD5(str(cfg)+wxid)[:16]``。

    关键：**不能只看有没有值就用**。cfgDword 可能是内存扫描撞到的错误候选
    （实测就撞过），不验证会把错 key 当成功，解出一堆乱码。这里对每个候选
    都调 :meth:`MediaReader.validate_key`，用真实 .dat 的首块密文试解并校验
    JPEG/PNG 头，通过才采用。
    """
    if args.image_key:
        media._image_key = args.image_key
        if media.validate_key(args.image_key):
            return True
        log("--image-key 未通过密文校验，改试其它来源")
        media._image_key = None

    digest = media.image_digest
    if digest and re.fullmatch(r"[0-9a-f]{32}", digest):
        if media.validate_key(digest[:16]):
            media._image_key = digest[:16]
            # XOR key 与 AES key 是两把独立的钥匙：cfgDword 可能是内存扫描撞到的
            # 错误候选（实测就撞过），不能直接拿它的低字节；按 media.py 的
            # _install_xor_key，优先从缩略图尾部 FF D9 反推。
            # 必须传一张真实的 .dat 路径：不传会退到 0x88 兜底，XOR 段解不开
            media._xor_key = media.resolve_xor_key(media.any_dat_path())
            log("图片 AES key 来自 imageDigest（xor=0x%02x）" % media._xor_key)
            return True

    cfg = media.cfg_dword
    if cfg:
        aes, xor = media.derive_from_cfg(cfg)
        if media.validate_key(aes):
            media._image_key = aes
            media._xor_key = xor
            log("图片 AES key 由 cfgDword 派生（xor=0x%02x）" % xor)
            return True
        log("cfgDword=%d 派生的 key 未通过校验（可能是内存扫描撞到的错误候选）" % cfg)
    return False


def _export_media(reader: MessageReader, usernames: List[str], args) -> int:
    """导出会话里的图片/语音；解不开的逐条说明原因，不中断整批。"""
    seed = _load_image_seed(reader.db, args)
    media = MediaReader(reader, image_key=None,
                        cfg_dword=seed.get("cfg_dword"),
                        image_digest=seed.get("image_digest"))
    if not _resolve_image_key(media, args):
        log("未取得可用的图片 AES key：图片将跳过（语音不受影响）。"
            "请在 Windows 上重新运行 extract_keys.py --write-cache 生成 keys.json")
    out_dir = args.out_dir or os.path.join(
        os.path.expanduser("~"), "Documents", "wechatauto_media")
    ok_img = ok_voice = skip = 0
    for u in usernames:
        msgs = reader.get_messages(u, limit=max(args.media_limit, 1))
        media_msgs = [m for m in msgs if m["type"] in ("图片", "语音")]
        print("\n会话 %s：%d 条媒体消息（共 %d 条消息）" % (u, len(media_msgs), len(msgs)))
        for m in media_msgs:
            if m["type"] == "图片":
                out = media.save_image(u, m.get("md5") or "", m.get("local_id"),
                                       out_dir=out_dir)
            elif m["type"] == "语音":
                st = media.voice_status(u, m["local_id"])
                out = (media.save_voice(u, m["local_id"], out_dir=out_dir,
                                        to_wav=getattr(args, "voice_to_wav", False))
                       if st["ok"] else None)
                if not st["ok"]:
                    log("  语音 %s 未落盘（%s）" % (m["local_id"], st["reason"]))
            else:
                out = None
            if out:
                print("  [OK] %s → %s" % (m["type"], out))
                if m["type"] == "图片":
                    ok_img += 1
                else:
                    ok_voice += 1
            else:
                skip += 1
    print("\n图片 %d 张、语音 %d 条导出完成；%d 条跳过（本机无缓存或缺密钥）"
          % (ok_img, ok_voice, skip))
    print("输出目录：%s" % out_dir)
    return 0 if (ok_img or ok_voice) else 2


def _run_watch(lst: Listener, ddb: DecryptedDB) -> int:
    """阻塞直到 Ctrl+C，然后停监听、关连接。"""
    lst.start()
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        lst.stop()
        ddb.close()
    print("\n已停止监听。")
    return 0


def nicks_name(reader: MessageReader, username: str) -> str:
    return reader.nickname_map().get(username, username)


if __name__ == "__main__":
    sys.exit(main())
