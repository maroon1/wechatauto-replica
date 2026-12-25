# -*- coding: utf-8 -*-
"""微信 4.x 数据库密钥独立提取脚本（不依赖 wechatauto 包，仅用标准库）。

原理与 wechatauto/db.py 的密钥提取一致，全程对 Weixin.exe 只读
（ReadProcessMemory；无注入、无写、无调试器）：

    1. 枚举 Weixin.exe 进程，扫描其可读内存区域；
    2. 定位字符串 ``com.Tencent.WCDB.Config.Cipher`` 的地址，按 ``[ptr][len]``
       结构回溯到配置对象，读出其数据块；
    3. 数据块与固定掩码 ``CONFIG_XOR_MASK`` 逐字节异或，得到明文配置
       ``x'<64位hex库密钥><32位hex盐>'``；
    4. 用 SQLCipher 4 页 1 的 HMAC（PBKDF2-HMAC-SHA512，256000 次迭代）对每个
       候选密钥逐库校验——零误报，同时判定密钥属于哪个账号目录；
    5. 扫描不到时回退“主密钥”路径：从 weixin.dll 的 movabs 指令簇取 XOR 材料，
       定位进程内 cfg 对象的密文槽，异或得主密钥，再按每库文件头 salt 派生
       库密钥并同样校验。

用法（Windows，微信已登录，64 位 Python）：

    python tools/extract_keys.py                        # 提取并打印
    python tools/extract_keys.py --db-dir D:\\xwechat_files
    python tools/extract_keys.py --account wxid_xxxx    # 只处理指定账号目录
    python tools/extract_keys.py --out keys.json        # 另存 JSON
    python tools/extract_keys.py --write-cache          # 写入 WeChatDB 可读的 keys.json

退出码：0 = 至少一个库拿到可用密钥；2 = 没有任何库通过校验或环境不满足。
"""
from __future__ import annotations

import argparse
import ctypes
import glob
import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from ctypes import wintypes
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

PAGE_SZ = 4096
RESERVE_SZ = 80          # 页尾保留：IV(16) + HMAC(64)
KDF_ITER = 256000        # SQLCipher4 / 微信魔改 WCDB 的 PBKDF2 迭代次数

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
READABLE_PROTECT = 0xE6  # READONLY|READWRITE|WRITECOPY|EXECUTE_READ|EXECUTE_READWRITE|EXECUTE_WRITECOPY
MAX_REGION = 0x10000000  # 单内存区域上限（256MB），跳过超大映射

CONFIG_CIPHER_NAME = b"com.Tencent.WCDB.Config.Cipher"
CONFIG_XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b"
    "450048844c2448488944254048584c24"
)
HEX_LITERAL_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")

# 主密钥 cfg 提取（同源算法，锚点每版本需重采）
#   weixin.dll 特征码(sub_1803308D0 机器码前缀，其后 4×movabs 立即数 = XOR 材料)
MASTER_DLL_PATTERN = bytes.fromhex(
    "83ec404889d64889cb0f57c00f1142100f11024c8bb1c8020000"
    "4883b9d0020000107209488b9bb8020000eb074881c3b8020000"
    "4d85f60f880a0200004983fe10736d4c89761048c746180f0000"
    "000f10030f110648b8"
)
MASTER_DLL_VERIFY = (b"488944242048b8", b"488944242848b8", b"488944243048b8")
MASTER_XOR_CORE = bytes.fromhex("0fb64c0c2030")  # 4.1.13+ XOR 核心循环特征
CFG_LANDMARK = b"global_config"                   # cfg 对象地标字符串（SSO 内联）
CFG_PTR_BACKS = (0x130, 0x138)                    # 地标前指针链回退偏移候选（4.1.10.31=0x130，4.1.7+/4.2.0.13=0x138）
MODULE_READ_CHUNK = 8 * 1024 * 1024               # 大模块分块读取，避免单次 RPM 失败
MODULE_MAX = 0x40000000
CFG_OFFSET = 0x68                                 # v18 → cfg 指针偏移（版本敏感）
CFG_WXID_OFF = 0x48                               # wxId std::string
CFG_CIPHER_OFF = 0x2B8                            # dbKey 密文 std::string（老链）
CFG_SINGLETON_RVA = 0xbcfbce8                     # 4.2.1.11: 全局单例槽 RVA（版本敏感，静态重采）
CFG_SING_OFF = 0x068                              # 4.2.1.11: cfg 对象在单例内的偏移
MGR_SINGLETON_RVA = 0xBB6B788                     # 4.2.0.53: 管理器单例槽 RVA（图片密钥种子链）
CFG_DWORD_OFF = 0x40                              # cfgDword：图片 AES/XOR 密钥派生源

TAG = "[extract_keys]"


# ---------------------------------------------------------------------------
# Windows 类型与 kernel32 绑定（非 Windows 平台允许 import，运行时再报错）
# ---------------------------------------------------------------------------
class _MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("__alignment1", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("__alignment2", wintypes.DWORD),
    ]


class _MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", ctypes.c_wchar * 256),
        ("szExePath", ctypes.c_wchar * 260),
    ]


def _bind_kernel32():
    if sys.platform != "win32":
        return None
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(_MBI), ctypes.c_size_t,
    ]
    k32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MODULEENTRY32W)]
    k32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MODULEENTRY32W)]
    return k32


_K32 = _bind_kernel32()


class ProcessMemory:
    """对目标进程的只读内存访问（ReadProcessMemory + VirtualQueryEx）。"""

    def __init__(self, pid: int):
        self.pid = pid
        self.handle = _K32.OpenProcess(
            PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
        if not self.handle:
            raise PermissionError(
                ctypes.get_last_error(), "OpenProcess 失败（权限不足或进程已退出）")

    def close(self) -> None:
        if self.handle:
            _K32.CloseHandle(self.handle)
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def read(self, addr: int, n: int) -> Optional[bytes]:
        """读取 n 字节；短读/失败一律返回 None（调用方按长度判定）。"""
        if not self.handle or n <= 0:
            return None
        buf = ctypes.create_string_buffer(n)
        got = ctypes.c_size_t(0)
        ok = _K32.ReadProcessMemory(
            self.handle, ctypes.c_void_p(addr), buf, n, ctypes.byref(got))
        if not ok or got.value != n:
            return None
        return buf.raw[:n]

    def read_u64(self, addr: int) -> Optional[int]:
        raw = self.read(addr, 8)
        return struct.unpack("<Q", raw)[0] if raw else None

    def readable_regions(self) -> Iterator[Tuple[int, int]]:
        """遍历 MEM_COMMIT 且可读、无 PAGE_GUARD、大小合理的内存区域 → (基址, 大小)。"""
        addr = 0
        while True:
            mbi = _MBI()
            if not _K32.VirtualQueryEx(self.handle, ctypes.c_void_p(addr),
                                       ctypes.byref(mbi), ctypes.sizeof(mbi)):
                break
            base = mbi.BaseAddress or 0
            size = int(mbi.RegionSize)
            if size <= 0:
                break
            if (mbi.State == MEM_COMMIT and (mbi.Protect & 0xFF) & READABLE_PROTECT
                    and not (mbi.Protect & PAGE_GUARD) and 0 < size < MAX_REGION):
                yield base, size
            addr = base + size

    def find_all(self, needle: bytes) -> List[int]:
        """在全部可读区域中搜索 needle，返回命中的绝对地址。"""
        hits: List[int] = []
        for base, size in self.readable_regions():
            buf = self.read(base, size)
            if not buf:
                continue
            pos = 0
            while True:
                pos = buf.find(needle, pos)
                if pos < 0:
                    break
                hits.append(base + pos)
                pos += 1
        return hits

    def read_module(self, base: int, size: int) -> bytes:
        """分块读取整个模块映像；任一分块失败则保留已读前缀。"""
        chunks: List[bytes] = []
        for off in range(0, size, MODULE_READ_CHUNK):
            part = self.read(base + off, min(MODULE_READ_CHUNK, size - off))
            if not part:
                break
            chunks.append(part)
        return b"".join(chunks)


def find_weixin_module(pid: int) -> Optional[Tuple[int, int, str]]:
    """返回 weixin.dll 的 (模块基址, 模块大小, 磁盘路径)；weixin.dll 为微信 4.x 主模块。"""
    snap = _K32.CreateToolhelp32Snapshot(0x08 | 0x10, pid)
    if not snap or snap in (-1, (1 << 64) - 1):
        return None
    try:
        me = _MODULEENTRY32W()
        me.dwSize = ctypes.sizeof(me)
        ok = _K32.Module32FirstW(snap, ctypes.byref(me))
        while ok:
            if me.szModule and me.szModule.lower() == "weixin.dll":
                return (me.modBaseAddr or 0), int(me.modBaseSize), me.szExePath
            me.dwSize = ctypes.sizeof(me)
            ok = _K32.Module32NextW(snap, ctypes.byref(me))
    finally:
        _K32.CloseHandle(snap)
    return None


def find_weixin_pids() -> List[int]:
    """枚举 Weixin.exe 的 PID（tasklist 输出为 GBK，显式指定编码）。"""
    try:
        r = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq Weixin.exe", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, encoding="gbk", errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError:
        return []
    pids: List[int] = []
    for line in (r.stdout or "").strip().splitlines():
        parts = line.strip('"').split('","')
        if len(parts) >= 2 and parts[1].isdigit():
            pids.append(int(parts[1]))
    return pids


# ---------------------------------------------------------------------------
# SQLCipher 4 页 1 校验（纯 hashlib/hmac，不需要 AES）
# ---------------------------------------------------------------------------
def pbkdf2_sha512(passwd: bytes, salt: bytes, iters: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha512", passwd, salt, iters, dklen=32)


def verify_enc_key(enc_key: bytes, page1: bytes, salt: Optional[bytes] = None) -> bool:
    """验证 enc_key 是否为 page1 的 SQLCipher 4 密钥。

    - 32 字节裸 key：默认用文件头前 16 字节作 salt（标准形式）；
    - 48 字节 key+salt：显式 salt 优先于文件头（cipher_plaintext_header_size 明文头模式）；
    - 也可单独传 salt 参数覆盖（供提取逻辑按 96hex 拆分尝试）。
    """
    if len(page1) < PAGE_SZ:
        return False
    if len(enc_key) == 48 and salt is None:
        enc_key, salt = enc_key[:32], enc_key[32:]
    if salt is None:
        salt = page1[:16]
    elif len(salt) != 16:
        return False
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = pbkdf2_sha512(enc_key, mac_salt, 2)
    hm = hmac.new(mac_key, page1[16: PAGE_SZ - RESERVE_SZ + 16], hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    return hmac.compare_digest(hm.digest(), page1[PAGE_SZ - 64: PAGE_SZ])


def probable_key(b: bytes) -> bool:
    """32 字节、字节种类足够多、且不是全 00/全 FF 才算可能的密钥。"""
    return (len(b) == 32 and len(set(b)) >= 15
            and b not in (b"\x00" * 32, b"\xff" * 32))


def read_page1(path: str) -> Optional[bytes]:
    try:
        with open(path, "rb") as f:
            page = f.read(PAGE_SZ)
    except OSError:
        return None
    return page if len(page) == PAGE_SZ else None


# ---------------------------------------------------------------------------
# 主路径：Config.Cipher 内存扫描
# ---------------------------------------------------------------------------
def _hex_key_runs(decoded: bytes) -> Iterator[Tuple[bytes, Optional[bytes]]]:
    """从异或后的明文配置里切出候选：``x'<64hex key><32hex salt>'`` → (key, salt|None)。

    hex 串长于 96 时按 32 hex 步进滑窗（配置里可能连续存多个库的 ``x'...``
    字面量），起点去重，与 db.py 一致。
    """
    for m in HEX_LITERAL_RE.finditer(decoded):
        run = m.group(1).decode().lower()
        starts = [0]
        if len(run) > 96:
            starts += list(range(0, len(run) - 63, 32))
            starts.append(len(run) - 64)
        for s in dict.fromkeys(starts):
            if s + 64 > len(run):
                continue
            cand = bytes.fromhex(run[s:s + 64])
            explicit = (bytes.fromhex(run[s + 64: s + 96])
                        if s + 96 <= len(run) else None)
            yield cand, explicit


def collect_cipher_candidates(pm: ProcessMemory, seen: Set[bytes]
                              ) -> Set[Tuple[bytes, Optional[bytes]]]:
    """扫描 Config.Cipher 配置对象，返回候选 {(32B key, 显式 salt|None)}（**不做账号校验**）。

    内存里的密钥属于当前登录账号，只有对正确的账号目录才能通过页 1 HMAC，
    因此这里只负责收集材料，校验交给调用方对每个账号目录分别做。
    """
    out: Set[Tuple[bytes, Optional[bytes]]] = set()
    needles = pm.find_all(CONFIG_CIPHER_NAME)
    if not needles:
        return out
    needle_set = set(needles)
    for addr in needles:
        # 配置对象里以 [ptr][len] 结构引用该字符串，搜索 (addr, len) 组合定位
        pair = struct.pack("<Q", addr) + struct.pack("<Q", len(CONFIG_CIPHER_NAME))
        for qaddr in pm.find_all(pair):
            node = pm.read(qaddr - 0x10, 0x50)
            if not node or len(node) < 0x40:
                continue
            if struct.unpack_from("<Q", node, 0x10)[0] not in needle_set:
                continue
            if struct.unpack_from("<Q", node, 0x18)[0] != len(CONFIG_CIPHER_NAME):
                continue
            config_ptr = struct.unpack_from("<Q", node, 0x28)[0]
            if not 0x10000 <= config_ptr < 0x800000000000:
                continue
            obj = pm.read(config_ptr + 0x88, 0x28)
            if not obj or len(obj) < 0x18:
                continue
            data_ptr = struct.unpack_from("<Q", obj, 0x8)[0]
            data_len = struct.unpack_from("<Q", obj, 0x10)[0]
            if not (0 < data_len <= 1024 and 0x10000 <= data_ptr < 0x800000000000):
                continue
            blob = pm.read(data_ptr, int(data_len))
            if not blob or len(blob) != data_len:
                continue
            decoded = bytes(
                v ^ CONFIG_XOR_MASK[i % len(CONFIG_XOR_MASK)]
                for i, v in enumerate(blob)
            )
            for cand, explicit in _hex_key_runs(decoded):
                if cand in seen or not probable_key(cand):
                    continue
                seen.add(cand)
                out.add((cand, None))
                if explicit:
                    out.add((cand, explicit))
    return out


def match_candidates(cands: Iterable[Tuple[bytes, Optional[bytes]]],
                     db_files: List[Tuple[str, str]],
                     pages: Dict[str, Optional[bytes]]) -> Dict[str, bytes]:
    """把候选材料对给定库列表逐个 HMAC 校验，返回 {rel: key}。

    存储形式按库的实际布局决定：**先按标准形式（文件头 salt）校验**，通过就
    存 32 字节裸密钥；只有标准形式验不过时（明文头库）才用候选自带的显式
    salt 并存成 48 字节 key+salt。顺序很关键：若先试显式 salt，标准库也会被
    存成 48 字节，解密时会走错分支（实测踩过：file is not a database）。
    """
    keys: Dict[str, bytes] = {}
    for cand, salt in cands:
        for rel, path in db_files:
            if rel in keys:
                continue
            page1 = pages.get(path)
            if page1 is None:
                continue
            if verify_enc_key(cand, page1):
                keys[rel] = cand                      # 标准库：32 字节
                break
            if salt and verify_enc_key(cand, page1, salt=salt):
                keys[rel] = cand + salt               # 明文头库：48 字节
                break
    return keys


# ---------------------------------------------------------------------------
# 回退路径：cfg 主密钥 → PBKDF2 派生逐库密钥
# ---------------------------------------------------------------------------
def _extract_movabs_xor_key(data: bytes) -> Optional[bytes]:
    """从 weixin.dll 映像字节提取老链 4×movabs 立即数（32 字节 XOR 材料）。

    特征码(sub_1803308D0 前缀)后紧跟 4 个 ``48 b8 <imm64>`` movabs 指令，
    立即数即主密钥的 XOR 材料。小版本通常不改此代码段，大版本需重采。
    """
    hit = data.find(MASTER_DLL_PATTERN)
    if hit < 0:
        return None
    take = min(200, len(data) - hit)
    hex_txt = data[hit:hit + take].hex()
    hex_txt = hex_txt[len(MASTER_DLL_PATTERN) * 2:]  # 丢弃特征码自身
    key = ""
    for vf in MASTER_DLL_VERIFY:
        if len(hex_txt) < 30 or hex_txt[16:30] != vf.decode():
            return None
        key += hex_txt[0:16]
        hex_txt = hex_txt[30:]
    if len(hex_txt) < 16:
        return None
    key += hex_txt[0:16]
    try:
        return bytes.fromhex(key)
    except ValueError:
        return None


def _extract_modern_cfg_candidates(data: bytes) -> List[Tuple[bytes, int]]:
    """从 weixin.dll 映像提取 4.1.13+ 的 (XOR 材料, 密文槽偏移) 候选。

    现代解密函数含多个 movabs 簇，dbKey 密文槽也会随版本漂移
    （4.2.0.13 实测 0x2B8→0x2F8）。按现代多 movabs 簇候选算法还原每个簇：

    1. 在 87 字节特征码后 0x800 内找 4 连
       ``48 b8 <imm64> / 48 89 44 24 <20|28|30|38>``，拼接 32 字节材料；
    2. 在簇前 0x300 内找 ``4C 8B B1 <szOff>`` + ``48 83 B9 <capOff>``
       且 ``capOff == szOff + 8``，反推密文槽 ``szOff - 0x10``；
    3. 簇后 0x500 内必须出现 XOR 核心循环 ``0f b6 4c 0c 20 30``。
    """
    hit = data.find(MASTER_DLL_PATTERN)
    if hit < 0:
        return []
    out: List[Tuple[bytes, int]] = []
    seen = set()
    i = hit
    end = min(len(data), hit + 0x800)
    while i + 60 <= end:
        if data[i:i + 2] != b"\x48\xb8":
            i += 1
            continue
        cursor = i
        key = bytearray()
        valid = True
        for slot in (0x20, 0x28, 0x30, 0x38):
            tail = bytes((0x48, 0x89, 0x44, 0x24, slot))
            if (cursor + 15 > len(data)
                    or data[cursor:cursor + 2] != b"\x48\xb8"
                    or data[cursor + 10:cursor + 15] != tail):
                valid = False
                break
            key += data[cursor + 2:cursor + 10]
            cursor += 15
        if not valid or len(key) != 32:
            i += 1
            continue
        cipher_off = -1
        begin = max(0, i - 0x300)
        for j in range(begin, i - 11):
            if data[j:j + 3] != b"\x4c\x8b\xb1":
                continue
            sz_off = struct.unpack_from("<I", data, j + 3)[0]
            for k in range(j + 7, min(i - 6, j + 21)):
                if data[k:k + 3] != b"\x48\x83\xb9":
                    continue
                cap_off = struct.unpack_from("<I", data, k + 3)[0]
                if cap_off == sz_off + 8:
                    cipher_off = sz_off - 0x10
            if cipher_off >= 0:
                break
        if cipher_off >= 0:
            core_hit = data.find(MASTER_XOR_CORE, cursor)
            if core_hit >= 0 and core_hit - cursor <= 0x500:
                item = (bytes(key), cipher_off)
                if item not in seen:
                    seen.add(item)
                    out.append(item)
        i = cursor
    return out


def _looks_like_hex_text(blob: bytes) -> bool:
    """32 字节且全部为 ASCII hex 字符 → 该槽存的是图片摘要等文本派生值。"""
    if len(blob) != 32:
        return False
    return all(v in b"0123456789abcdefABCDEF" for v in blob)


def _read_remote_string(pm: ProcessMemory, addr: int) -> str:
    """跨进程读 MSVC x64 std::string（SSO: size<=15 内联，否则堆指针）。"""
    sz_buf = pm.read(addr + 16, 8)
    if not sz_buf:
        return ""
    size = struct.unpack_from("<Q", sz_buf)[0]
    if size <= 0 or size > 0x7FFFFFFF:
        return ""
    if size <= 15:
        data = pm.read(addr, size)
    else:
        p_buf = pm.read(addr, 8)
        if not p_buf:
            return ""
        data = pm.read(struct.unpack_from("<Q", p_buf)[0], size)
    if not data:
        return ""
    return data[:size].decode("utf-8", "replace")


def _read_remote_bytes(pm: ProcessMemory, addr: int) -> Optional[bytes]:
    """跨进程读字节缓冲（std::string 布局：data@+0, size@+16, cap@+24）。"""
    sz_buf = pm.read(addr + 16, 8)
    if not sz_buf:
        return None
    size = struct.unpack_from("<Q", sz_buf)[0]
    if size <= 0 or size > 0x400:
        return None
    cap_buf = pm.read(addr + 24, 4)
    cap = struct.unpack_from("<I", cap_buf)[0] if cap_buf else 0
    if (cap | 0xF) == 0xF:
        data = pm.read(addr, size)           # SSO 内联
    else:
        p_buf = pm.read(addr, 8)
        if not p_buf:
            return None
        data = pm.read(struct.unpack_from("<Q", p_buf)[0], size)
    if not data or len(data) != size:
        return None
    return data[:size]


def _find_sso_landmark(image: bytes, landmark: bytes) -> int:
    """在模块映像里从后往前找内联 SSO 的地标字符串，返回 size 字段的偏移。

    扫描条件：``size@+16 == len(landmark)`` 且 ``cap@+24 | 0xF == 0xF``（SSO 容量），
    且 size 字段 8 字节对齐（std::string 对象对齐）。从后往前找是因为映像里
    可能同时存在 .rdata 的普通字面量和 .data 的静态 std::string 对象。
    """
    search_end = len(image)
    while True:
        idx = image.rfind(landmark, 0, search_end)
        if idx < 0:
            return -1
        size_off = idx + 16
        if (size_off % 8 == 0 and size_off + 12 <= len(image)
                and struct.unpack_from("<I", image, size_off)[0] == len(landmark)):
            cap = struct.unpack_from("<I", image, size_off + 8)[0]
            if cap and (cap | 0xF) == 0xF:
                return size_off
        search_end = idx


def _locate_cfg(pm: ProcessMemory, dll_base: int, image: bytes) -> int:
    """定位进程内 cfg 对象地址；找不到返回 0。

    1. 4.2.1.11 单例链：``*(weixin.dll + CFG_SINGLETON_RVA)`` →
       ``[singleton + CFG_SING_OFF]`` → cfg（该版本地标链已失效）；
    2. 地标链（4.1.x / 4.2.0.x）：映像内 ``global_config`` SSO 地标 →
       ``v18 = *(base + pos - back)`` → ``cfg = *(v18 + CFG_OFFSET)``，
       回退偏移 back 按版本候选自适应。
    """
    sg_buf = pm.read(dll_base + CFG_SINGLETON_RVA, 8)
    if sg_buf:
        singleton = struct.unpack_from("<Q", sg_buf)[0]
        if 0x10000 <= singleton < 0x800000000000:
            cfg_ptr_buf = pm.read(singleton + CFG_SING_OFF, 8)
            if cfg_ptr_buf:
                cand = struct.unpack_from("<Q", cfg_ptr_buf)[0]
                if 0x10000 <= cand < 0x800000000000:
                    return cand
    pos = _find_sso_landmark(image, CFG_LANDMARK)
    if pos < 0:
        return 0
    for back in CFG_PTR_BACKS:
        v18 = pm.read_u64(dll_base + pos - back)
        if not v18:
            continue
        cand = pm.read_u64(v18 + CFG_OFFSET)
        if cand and 0x10000 <= cand < 0x800000000000:
            return cand
    return 0


def extract_image_key_seed(pm: ProcessMemory) -> Optional[Tuple[int, Optional[str]]]:
    """被动只读提取图片密钥派生种子 ``(cfgDword, imageDigestHex32|None)``。

    与 wechatauto/db.py 的 ``extract_image_key_seed`` 同源，按版本依次尝试：

        1. 4.2.0.53 管理器链：``mgr = *(dll + MGR_SINGLETON_RVA)`` →
           ``account = *(mgr + 0x68)`` → ``cfgDword = *(account + CFG_DWORD_OFF)``，
           摘要 = ``*(account + CFG_CIPHER_OFF)`` 的掩码串 XOR weixin.dll 里的
           movabs 材料；
        2. 4.2.1.11 单例链：``*(dll + CFG_SINGLETON_RVA)`` →
           ``[singleton + CFG_SING_OFF]`` → cfg，再取同两处字段；
        3. 老版本回退：global_config 地标链（``_locate_cfg``）。

    ``cfgDword`` 用于派生图片 AES/XOR 密钥，拿到后图片可**离线**解密，
    不必再扫进程内存。全程 ReadProcessMemory 只读。
    """
    mod = find_weixin_module(pm.pid)
    if not mod:
        return None
    dll_base, mod_size, dll_path = mod
    if not dll_base:
        return None
    xor_mat: Optional[bytes] = None
    try:
        with open(dll_path, "rb") as f:
            xor_mat = _extract_movabs_xor_key(f.read())
    except OSError:
        xor_mat = None

    def _digest_from(cfg: int) -> Optional[str]:
        """cfg+CFG_CIPHER_OFF 是被 movabs 材料异或过的 MD5hex32 文本。"""
        sb = pm.read(cfg + CFG_CIPHER_OFF, 48)
        if not sb:
            return None
        sptr = struct.unpack_from("<Q", sb, 0)[0]
        slen = struct.unpack_from("<Q", sb, 16)[0]
        if not (sptr and 0 < slen <= 256):
            return None
        masked = pm.read(sptr, min(slen, 64))
        if not (masked and xor_mat):
            return None
        text = bytes(b ^ xor_mat[i % 32] for i, b in enumerate(masked)
                     ).decode("ascii", "replace")
        return text if re.fullmatch(r"[0-9a-f]{32}", text) else None

    # ── 链 1：4.2.0.53 管理器单例 ──
    mgr = pm.read_u64(dll_base + MGR_SINGLETON_RVA)
    if mgr and 0x10000 < mgr < 0x7FFFFFFFFFFF:
        account = pm.read_u64(mgr + 0x68)
        if account and 0x10000 < account < 0x7FFFFFFFFFFF:
            n_val = pm.read_u64(account + CFG_DWORD_OFF)
            if n_val is not None and 0 < n_val < 0xFFFFFFFF:
                return n_val, _digest_from(account)

    # ── 链 2：4.2.1.11 全局单例 ──
    sg_buf = pm.read(dll_base + CFG_SINGLETON_RVA, 8)
    if sg_buf:
        singleton = struct.unpack_from("<Q", sg_buf)[0]
        if 0x10000 < singleton < 0x7FFFFFFFFFFF:
            cfg_ptr_buf = pm.read(singleton + CFG_SING_OFF, 8)
            if cfg_ptr_buf:
                cfg = struct.unpack_from("<Q", cfg_ptr_buf)[0]
                if 0x10000 < cfg < 0x7FFFFFFFFFFF:
                    n_val = pm.read_u64(cfg + CFG_DWORD_OFF)
                    if n_val is not None and 0 < n_val < 0xFFFFFFFF:
                        return n_val, _digest_from(cfg)

    # ── 链 3：老版本 global_config 地标链 ──
    cfg = _locate_cfg(pm, dll_base, pm.read_module(dll_base, mod_size))
    if cfg:
        n_val = pm.read_u64(cfg + CFG_DWORD_OFF)
        if n_val is not None and 0 < n_val < 0xFFFFFFFF:
            return n_val, _digest_from(cfg)
    return None


def extract_master_key_candidates(pm: ProcessMemory) -> Tuple[str, List[str]]:
    """从 Weixin.exe 进程提取 (wxId, [候选主密钥 hex, ...])。

    流程（同源算法）：定位 cfg 对象 → 读 ``cfg+CFG_WXID_OFF`` wxId → 逐个
    尝试候选密文槽（老链 cfg+0x2B8 + DLL movabs 材料；现代链从 DLL 多 movabs
    簇反推 (材料, 槽偏移)，覆盖 0x2B8→0x2F8 漂移）。XOR 后若为 32 位 ASCII
    hex 文本，说明该槽已改存图片摘要（imageAesKey 文本），跳过。

    与 db.py 的差别：这里返回**全部**候选而不是首个非文本候选，由调用方
    对每个账号目录用页 1 HMAC 逐个校验（多候选时只有密码学校验能区分）。
    """
    mod = find_weixin_module(pm.pid)
    if not mod:
        return "", []
    dll_base, mod_size, dll_path = mod
    if not dll_base or mod_size <= 0 or mod_size >= MODULE_MAX:
        return "", []
    image = pm.read_module(dll_base, mod_size)
    if not image:
        return "", []
    cfg = _locate_cfg(pm, dll_base, image)
    if not cfg:
        return "", []
    wxid = _read_remote_string(pm, cfg + CFG_WXID_OFF)

    # XOR 材料：优先读磁盘上的 weixin.dll（与内存映像同内容），失败则扫内存映像
    dll_data = b""
    try:
        with open(dll_path, "rb") as f:
            dll_data = f.read()
    except OSError:
        pass
    candidates: List[Tuple[bytes, int]] = []
    legacy = _extract_movabs_xor_key(dll_data or image)
    if legacy:
        candidates.append((legacy, CFG_CIPHER_OFF))
    for material, off in _extract_modern_cfg_candidates(dll_data or image):
        if (material, off) not in candidates:
            candidates.append((material, off))

    out: List[str] = []
    for material, off in candidates:
        cipher = _read_remote_bytes(pm, cfg + off)
        if not cipher or len(cipher) != 32 or len(material) != 32:
            continue
        master = bytes(a ^ b for a, b in zip(cipher, material))
        if _looks_like_hex_text(master):
            continue
        hex_key = master.hex()
        if hex_key not in out:
            out.append(hex_key)
    return wxid, out


def derive_keys_from_master(master_hex: str, db_files: List[Tuple[str, str]],
                            pages: Dict[str, Optional[bytes]]) -> Dict[str, bytes]:
    """主密钥派生逐库密钥：PBKDF2-HMAC-SHA512(主密钥, 库头 salt, KDF_ITER)。

    微信 4.x 为单一主密钥 + 每库随机 salt 派生独立库密钥（SQLCipher4
    passphrase 语义）。仅返回通过页 1 HMAC 校验的派生密钥。
    """
    try:
        master = bytes.fromhex(master_hex)
    except ValueError:
        return {}
    if len(master) != 32:
        return {}
    keys: Dict[str, bytes] = {}
    for rel, path in db_files:
        page1 = pages.get(path)
        if page1 is None:
            continue
        derived = pbkdf2_sha512(master, page1[:16], KDF_ITER)
        if verify_enc_key(derived, page1):
            keys[rel] = derived
    return keys


# ---------------------------------------------------------------------------
# 微信数据目录定位（与 db.py 的 auto_detect_db_dir 同源）
# ---------------------------------------------------------------------------
def _extract_path_from_config(content: str) -> Optional[str]:
    """从配置文件内容中提取数据目录路径（JSON 字段 / 纯路径 / 任意文本兜底）。"""
    content = (content or "").strip().lstrip("\ufeff")
    if not content:
        return None
    try:
        obj = json.loads(content)
        if isinstance(obj, dict):
            for key in ("dataDir", "data_dir", "fileSavePath", "savePath",
                        "path", "defaultFileSavePath"):
                v = obj.get(key)
                if isinstance(v, str) and v.strip():
                    return v.strip()
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, str) and re.match(r"^[A-Za-z]:[\\/]", item):
                    return item
    except Exception:
        pass
    if re.match(r"^[A-Za-z]:[\\/]", content):
        return content
    m = re.search(r"[A-Za-z]:[\\/][^\s\x00-\x1f\"']+", content)
    if m:
        return _abs_root(m.group(0))        # 不能用 rstrip：'d:\\' 会变成 'd:'（盘符相对）
    return None


def _config_candidates() -> List[str]:
    """可能的微信 4.x 配置目录（按新旧版本与 32/64 位安装差异）。"""
    out = []
    for env in ("APPDATA", "LOCALAPPDATA"):
        base = os.environ.get(env, "")
        if base:
            out.extend([
                os.path.join(base, "Tencent", "xwechat"),
                os.path.join(base, "Tencent", "xwechat", "config"),
                os.path.join(base, "Tencent", "WeChat"),
            ])
    return out


def _registry_data_dirs() -> List[str]:
    """从注册表读取可能指向数据目录的值（用户自定义保存位置时补充来源）。"""
    try:
        import winreg
    except ImportError:
        return []
    dirs = []
    for hive, sub in (
        (winreg.HKEY_CURRENT_USER, r"Software\Tencent\xwechat"),
        (winreg.HKEY_CURRENT_USER, r"Software\Tencent\xwechat\config"),
        (winreg.HKEY_CURRENT_USER, r"Software\Tencent\WeChat"),
    ):
        try:
            key = winreg.OpenKey(hive, sub)
        except OSError:
            continue
        try:
            i = 0
            while True:
                try:
                    name, data, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                if not isinstance(data, str) or not data.strip():
                    continue
                if any(k in name.lower() for k in ("path", "dir", "save")):
                    dirs.append(data.strip())
        finally:
            winreg.CloseKey(key)
    return dirs


def _abs_root(path: str) -> str:
    """把目录路径规范化成绝对路径，尤其修好「盘符根目录」这一类。

    ``rstrip("\\\\/")`` 会把 ``d:\\`` 变成盘符相对的 ``d:``；normpath 保留根目录语义，
    再补一手「只写了盘符没写分隔符」的输入。
    """
    p = os.path.normpath(path or "")
    if re.match(r"^[A-Za-z]:$", p):          # "d:" 这种盘符相对写法
        p = p + os.sep
    return p


def _locate_account_root(root: Optional[str]) -> Optional[str]:
    """在候选根目录下定位「包含账号目录」的目录（以含 db_storage 子目录为准）。

    兼容两种布局：``<root>/xwechat_files/<account>/db_storage`` 与
    ``<root>/<account>/db_storage``。返回的目录即账号目录的父目录。
    """
    if not root or not os.path.isdir(root):
        return None
    root = _abs_root(root)
    candidates = [root]
    for name in ("xwechat_files", "WeChat Files", "xwechat_files_data"):
        candidates.append(os.path.join(root, name))
    seen = set()
    for cand in candidates:
        cand = _abs_root(cand)
        if cand in seen or not os.path.isdir(cand):
            continue
        seen.add(cand)
        try:
            dirs = os.listdir(cand)
        except OSError:
            continue
        if any(os.path.isdir(os.path.join(cand, d, "db_storage")) for d in dirs):
            return cand
    return None


def _windows_documents_dir() -> Optional[str]:
    """读取 Windows 当前「文档」目录（需要 pywin32，缺失时返回 None）。"""
    try:
        from win32com.shell import shell
    except ImportError:
        return None
    try:
        return shell.SHGetKnownFolderPath(shell.FOLDERID_Documents)
    except Exception:
        return None


def auto_detect_db_dir() -> Optional[str]:
    """自动定位微信 4.x 数据目录：配置文件 → 注册表 → 「文档」目录兜底。"""
    for cfg_dir in _config_candidates():
        if not os.path.isdir(cfg_dir):
            continue
        for fp in glob.glob(os.path.join(cfg_dir, "*")):
            if os.path.isdir(fp):
                continue
            try:
                with open(fp, "r", encoding="utf-8") as f:
                    raw = f.read(8192)
            except (UnicodeDecodeError, OSError):
                try:
                    with open(fp, "r", encoding="gbk") as f:
                        raw = f.read(8192)
                except (UnicodeDecodeError, OSError):
                    continue
            path = _extract_path_from_config(raw)
            if not path:
                continue
            hit = _locate_account_root(path)
            if hit:
                return hit
    for p in _registry_data_dirs():
        hit = _locate_account_root(p)
        if hit:
            return hit
    userprofile = os.environ.get("USERPROFILE", "")
    documents = _windows_documents_dir()
    for base in (documents, os.path.join(userprofile, "Documents"), userprofile):
        hit = _locate_account_root(base)
        if hit:
            return hit
    return None


def find_account_dirs(db_dir: str) -> List[str]:
    """列出 db_dir 下所有含 db_storage 子目录的账号目录（微信号不一定以 wxid_ 开头）。"""
    out = []
    try:
        for name in os.listdir(db_dir):
            p = os.path.join(db_dir, name, "db_storage")
            if os.path.isdir(p):
                out.append(os.path.join(db_dir, name))
    except OSError:
        pass
    return sorted(out)


def collect_db_files(account_dir: str) -> List[Tuple[str, str]]:
    """列出账号目录 db_storage 下的全部 .db → (相对路径, 绝对路径)。

    migrate 目录下的 unspportmsg.db 是微信保留的未支持消息库，进程内存中
    不存在对应密钥，排除以免干扰统计；-wal/-shm 不是独立库，也排除。
    """
    files: List[Tuple[str, str]] = []
    base = os.path.join(account_dir, "db_storage")
    for root, _, names in os.walk(base):
        if os.path.normcase(os.path.relpath(root, base)).startswith("migrate"):
            continue
        for name in names:
            if not name.endswith(".db") or name.endswith(("-wal", "-shm")):
                continue
            path = os.path.join(root, name)
            files.append((os.path.relpath(path, base), path))
    return files


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def log(msg: str) -> None:
    print("%s %s" % (TAG, msg))


def _print_keys(acct: str, files: List[Tuple[str, str]], keys: Dict[str, bytes]) -> None:
    log("账号 %s：%d/%d 个库密钥通过校验%s"
        % (acct, len(keys), len(files),
           "" if keys else "（密钥不属于此账号，或该账号未登录）"))
    for rel, _ in files:
        k = keys.get(rel)
        if k:
            print("    %-40s %s%s" % (rel, k.hex(),
                                     "" if len(k) == 32 else "  (含显式盐的明文头库)"))


def _write_json(path: str, data: dict) -> bool:
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except OSError as e:
        log("写入 %s 失败：%r" % (path, e))
        return False
    log("已写入 %s" % path)
    return True


def extract_keys(db_dir: Optional[str], account: Optional[str],
                 pids: Optional[List[int]]) -> Tuple[Dict[str, Dict[str, bytes]],
                                                     Dict[str, List[Tuple[str, str]]],
                                                     List[str],
                                                     Dict[str, Tuple[int, Optional[str]]]]:
    """执行完整提取。

    返回 ``({账号: {rel: key}}, {账号: [(rel, path)]}, 日志行, 图片密钥种子)``。
    图片密钥种子为 ``{"*": (cfgDword, imageDigestHex32|None)}``（单例，与账号无关），
    拿不到时为空 dict——它只影响图片解密，不影响数据库密钥结果。
    """
    notes: List[str] = []
    root = db_dir or auto_detect_db_dir()
    if not root:
        raise RuntimeError("未找到微信数据库目录，请用 --db-dir 手动指定")
    notes.append("数据目录: %s" % root)
    accounts = find_account_dirs(root)
    if account:
        accounts = [d for d in accounts if os.path.basename(d) == account]
        if not accounts:
            raise RuntimeError("数据目录下不存在账号 %r（需为含 db_storage 的目录名）" % account)
    if not accounts:
        raise RuntimeError("数据目录 %s 下没有找到任何账号目录（db_storage）" % root)

    targets: Dict[str, List[Tuple[str, str]]] = {}
    pages: Dict[str, Optional[bytes]] = {}
    for d in accounts:
        acct = os.path.basename(d)
        files = collect_db_files(d)
        targets[acct] = files
        for _rel, path in files:
            pages[path] = read_page1(path)
    notes.append("账号目录: %s" % ", ".join(
        "%s(%d 个库)" % (a, len(f)) for a, f in targets.items()))

    weixin_pids = pids or find_weixin_pids()
    if not weixin_pids:
        raise RuntimeError("未检测到 Weixin.exe，请先登录微信再运行")
    notes.append("Weixin.exe PID: %s" % weixin_pids)

    # 主路径：Config.Cipher 内存扫描 → 逐账号 HMAC 校验
    cands: Set[Tuple[bytes, Optional[bytes]]] = set()
    seen: Set[bytes] = set()
    # 图片密钥种子（cfgDword / imageDigest）：与数据库密钥同一趟扫描顺带提取，
    # 拿到后 read_messages.py 可离线派生图片 AES/XOR key，无需再碰进程内存。
    img_seeds: Dict[str, Tuple[int, Optional[str]]] = {}
    for pid in weixin_pids:
        try:
            pm = ProcessMemory(pid)
        except PermissionError as e:
            notes.append("PID %d: OpenProcess 失败（error %s）——请以管理员身份运行，"
                         "或确认 Python 与微信的权限级别一致" % (pid, e.errno))
            continue
        with pm:
            cands |= collect_cipher_candidates(pm, seen)
            if not img_seeds:
                try:
                    seed = extract_image_key_seed(pm)
                except Exception as e:  # noqa: BLE001 — 种子失败不影响数据库密钥
                    notes.append("PID %d: 图片密钥种子提取失败（%r）" % (pid, e))
                    seed = None
                if seed:
                    img_seeds["*"] = seed
                    notes.append("图片密钥种子 cfgDword=%d%s"
                                 % (seed[0], "（含 imageDigest）" if seed[1] else ""))
    notes.append("Config.Cipher 候选密钥数: %d" % len(cands))

    results: Dict[str, Dict[str, bytes]] = {}
    keyed: set = set()
    for acct, files in targets.items():
        results[acct] = match_candidates(cands, files, pages) if cands else {}
        if results[acct]:
            keyed.add(acct)
            _print_keys(acct, files, results[acct])

    # 回退路径：候选为空或全部校验失败时，尝试 cfg 主密钥派生
    if not keyed:
        masters: List[str] = []
        master_wxid = ""
        for pid in weixin_pids:
            try:
                pm = ProcessMemory(pid)
            except PermissionError:
                continue
            with pm:
                try:
                    wxid, hexes = extract_master_key_candidates(pm)
                except (AttributeError, OSError) as e:
                    # 快照/模块枚举失败（权限、进程刚退出）：只记录，不影响主路径结果
                    notes.append("PID %d: 主密钥回退路径不可用（%r）" % (pid, e))
                    continue
            if wxid and not master_wxid:
                master_wxid = wxid
            for h in hexes:
                if h not in masters:
                    masters.append(h)
        if master_wxid:
            notes.append("cfg 对象 wxid: %s" % master_wxid)
        notes.append("cfg 主密钥候选数: %d" % len(masters))
        for mh in masters:
            for acct, files in targets.items():
                if acct in keyed:
                    continue
                derived = derive_keys_from_master(mh, files, pages)
                if derived:
                    notes.append("主密钥 %s... 可派生账号 %s 的库密钥"
                                 % (mh[:8], acct))
                    results[acct] = derived
                    keyed.add(acct)
                    _print_keys(acct, files, derived)
    for acct, files in targets.items():
        if acct not in keyed:
            _print_keys(acct, files, results[acct])
    return results, targets, notes, img_seeds


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="微信 4.x 数据库密钥独立提取（只读扫描 Weixin.exe 进程内存）")
    p.add_argument("--db-dir", help="微信数据目录（含各账号目录的父目录），默认自动探测")
    p.add_argument("--account", help="只处理指定账号目录名（如 wxid_xxxx_ab12）")
    p.add_argument("--pid", type=int, action="append",
                   help="指定 Weixin.exe 进程 PID（可重复），默认自动枚举")
    p.add_argument("--out", help="把密钥另存为 JSON：{账号: {库相对路径: hex}}")
    p.add_argument("--write-cache", action="store_true",
                   help="写入 WeChatDB 可直接读取的 keys.json（%%TEMP%%\\wechatauto_db\\<账号>\\）")
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if sys.maxsize <= 2 ** 32:
        log("当前 Python 是 32 位，无法读取 64 位微信进程内存，请改用 64 位 Python")
        return 2
    if _K32 is None:
        log("本脚本仅支持 Windows（需要读取 Weixin.exe 进程内存）")
        return 2
    try:
        results, targets, notes, img_seeds = extract_keys(
            args.db_dir, args.account, args.pid)
    except RuntimeError as e:
        log(str(e))
        return 2

    print()
    for line in notes:
        log(line)
    total_ok = sum(len(k) for k in results.values())
    total_db = sum(len(f) for f in targets.values())
    log("合计: %d/%d 个库拿到可用密钥" % (total_ok, total_db))

    def _payload(account: str, keys: Dict[str, bytes]) -> dict:
        """单账号 keys.json 内容：库密钥 + 图片密钥种子（同一份文件，便于搬运）。"""
        out = {r: k.hex() for r, k in keys.items()}
        seed = img_seeds.get("*")
        if seed:
            out["__image_seed__"] = {"cfg_dword": seed[0], "image_digest": seed[1]}
        return out

    if args.out and results:
        _write_json(args.out, {a: _payload(a, ks) for a, ks in results.items()})
    if args.write_cache:
        for acct, keys in results.items():
            if not keys:
                continue
            path = os.path.join(tempfile.gettempdir(), "wechatauto_db", acct, "keys.json")
            _write_json(path, _payload(acct, keys))
    if img_seeds.get("*"):
        cfg, digest = img_seeds["*"]
        log("图片密钥：cfg_dword=%d image_digest=%s" % (cfg, digest or "(无)"))
        log("  read_messages.py 解图片时加 --cfg-dword %d 即可" % cfg)
    return 0 if total_ok else 2


if __name__ == "__main__":
    sys.exit(main())
