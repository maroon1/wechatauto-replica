"""tools/read_messages.py 的离线回归：合成 SQLCipher-4 数据集，不连接真实微信。

覆盖：页 1 HMAC 密钥校验、按页 AES 解密、-wal 已提交帧合并（只存在于 WAL 的
消息可读）、跨 message_N.db 分片按 sort_seq 合并、real_sender_id 按分片
Name2Id 解析、昵称/会话解析，以及 Listener 水位推进。

依赖 cryptography（read_messages.py 本身就需要）。
"""
import hashlib
import hmac
import importlib.util
import json
import os
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("read_messages", HERE / "read_messages.py")
rm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rm)

PAGE = rm.PAGE_SZ
RESERVE = rm.RESERVE_SZ
USABLE = PAGE - RESERVE


# ---------------------------------------------------------------------------
# 合成加密库：reserve-aware 明文页 + SQLCipher-4 页加密
# ---------------------------------------------------------------------------
def _varint(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    out = []
    while n:
        out.append(n & 0x7F)
        n >>= 7
    out.reverse()
    return bytes([b | 0x80 for b in out[:-1]]) + bytes([out[-1]])


def _record(values) -> bytes:
    serials, payload = [], b""
    for v in values:
        if v is None:
            serials.append(0)
        elif isinstance(v, int):
            if -128 <= v < 128:
                serials.append(1); payload += struct.pack(">b", v)
            elif -32768 <= v < 32768:
                serials.append(2); payload += struct.pack(">h", v)
            else:
                serials.append(4); payload += struct.pack(">i", v)
        elif isinstance(v, str):
            b = v.encode("utf-8")
            serials.append(13 + 2 * len(b)); payload += b
        elif isinstance(v, (bytes, bytearray)):
            serials.append(12 + 2 * len(v)); payload += bytes(v)
        else:
            raise TypeError(repr(v))
    head = b"".join(_varint(s) for s in serials)
    hdr_size = len(head) + len(_varint(len(head) + 1))
    return _varint(hdr_size) + head + payload


def _leaf_page(rows, header_offset: int = 0) -> bytes:
    """表叶子页(0x0d)，单元格排在可用区顶部，页尾保留字节永不触碰。"""
    cells = []
    for rowid, values in rows:
        rec = _record(values)
        cells.append(_varint(len(rec)) + _varint(rowid) + rec)
    offsets, pos = [], USABLE
    for c in reversed(cells):
        pos -= len(c)
        offsets.append(pos)
    offsets.reverse()
    hdr = b"\x0d" + struct.pack(">HHH", 0, len(cells),
                                offsets[0] if offsets else USABLE) + b"\x00"
    ptr = b"".join(struct.pack(">H", o) for o in offsets)
    page = bytearray(PAGE)
    page[header_offset:header_offset + 8] = hdr
    page[header_offset + 8:header_offset + 8 + len(ptr)] = ptr
    for c, o in zip(cells, offsets):
        page[o:o + len(c)] = c
    return bytes(page)


def _sqlite_header() -> bytes:
    """取一份真实 sqlite 文件头作为模板（避免手写字段出错）。"""
    fd, tmp = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    os.unlink(tmp)
    try:
        c = sqlite3.connect(tmp)
        try:
            c.execute("PRAGMA page_size=%d" % PAGE)
            c.execute("CREATE TABLE _h(x)")
            c.commit()
        finally:
            c.close()
        with open(tmp, "rb") as f:
            return f.read(100)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def write_db(path: str, tables: dict, header_template: bytes = None) -> None:
    """写单 schema、每表一个叶子页的数据库：{name: {"sql", "rows": [(rowid, values)]}}。"""
    master_rows, pgno = [], 2
    for name, spec in tables.items():
        spec["root"] = pgno
        pgno += 1
        master_rows.append((len(master_rows) + 1,
                            ("table", name, name, spec["root"], spec["sql"])))
    page1 = bytearray(_leaf_page(master_rows, header_offset=100))
    hdr = bytearray(header_template[:100] if header_template else bytes(100))
    hdr[0:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", hdr, 16, PAGE)
    hdr[20] = RESERVE
    struct.pack_into(">I", hdr, 28, pgno - 1)
    struct.pack_into(">I", hdr, 40, 1)
    struct.pack_into(">I", hdr, 44, 4)
    struct.pack_into(">I", hdr, 56, 1)
    hdr[96:100] = struct.pack(">I", 3040000)
    page1[0:100] = hdr
    with open(path, "wb") as f:
        f.write(bytes(page1))
        for spec in tables.values():
            f.write(_leaf_page(spec["rows"]))


def _hmac_page(mac_key: bytes, body: bytes, iv: bytes, pgno: int) -> bytes:
    h = hmac.new(mac_key, body + iv, hashlib.sha512)
    h.update(struct.pack("<I", pgno))
    return h.digest()


def encrypt_pages(plain: bytes, key: bytes, salt: bytes) -> bytes:
    """把 reserve-aware 明文库整页加密成微信布局（页 1 前 16 字节明文 salt）。"""
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", key, mac_salt, 2, dklen=32)
    out = bytearray()
    for pgno in range(1, len(plain) // PAGE + 1):
        page = plain[(pgno - 1) * PAGE: pgno * PAGE]
        body = page[16:PAGE - RESERVE] if pgno == 1 else page[:PAGE - RESERVE]
        iv = bytes((pgno + 3) & 0xFF for _ in range(16))
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        enc_body = enc.update(body) + enc.finalize()
        out += (salt if pgno == 1 else b"") + enc_body + iv + _hmac_page(mac_key, enc_body, iv, pgno)
    return bytes(out)


def make_wal(frames, key: bytes, salt: bytes, wal_salt: bytes = b"WALSALT!") -> bytes:
    """frames: [(pgno, plaintext_page)]，共享 WAL salt，最后一帧带提交标记。"""
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", key, mac_salt, 2, dklen=32)
    hdr = struct.pack(">IIII", 0x377F0682, 3007000, 0, 0) + wal_salt + b"\x00" * 8
    body = b""
    for i, (pgno, page) in enumerate(frames):
        body_page = page[16:PAGE - RESERVE] if pgno == 1 else page[:PAGE - RESERVE]
        iv = bytes((pgno + 7 + i) & 0xFF for _ in range(16))
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        enc_body = enc.update(body_page) + enc.finalize()
        fh = struct.pack(">I", pgno) + struct.pack(">I", 1 if i == len(frames) - 1 else 0)
        fh += wal_salt + b"\x00" * 8
        body += fh + enc_body + iv + _hmac_page(mac_key, enc_body, iv, pgno)
    return hdr + body


MSG_COLS = ("local_id INTEGER PRIMARY KEY, local_type INTEGER, real_sender_id INTEGER, "
            "create_time INTEGER, message_content BLOB, source TEXT, packed_info_data BLOB, "
            "compress_content BLOB, server_id INTEGER, sort_seq INTEGER")
HDR = _sqlite_header()


def _row(lid, seq, text, sender=1):
    # local_id 为 INTEGER PRIMARY KEY：记录里存 NULL，rowid 承载它
    return (lid, (None, 1, sender, 1700000000 + seq, text.encode(), "", None, None, 0, seq))


def build_account(root: str) -> dict:
    """构造 wxid_test_ab12 账号：contact/session/message_0/message_1，message_0 带 WAL。"""
    acct = os.path.join(root, "wxid_test_ab12", "db_storage")
    for sub in ("contact", "session", "message", "migrate"):
        os.makedirs(os.path.join(acct, sub), exist_ok=True)
    keys = {}

    def make(rel, tables, key, salt, wal_frames=None):
        path = os.path.join(acct, rel.replace("/", os.sep))
        plain = path + ".plain"
        write_db(plain, tables, header_template=HDR)
        with open(plain, "rb") as f:
            enc = encrypt_pages(f.read(), key, salt)
        os.unlink(plain)
        with open(path, "wb") as f:
            f.write(enc)
        if wal_frames:
            with open(path + "-wal", "wb") as f:
                f.write(make_wal(wal_frames, key, salt))
        keys[rel] = key

    md5_alice = hashlib.md5(b"wxid_alice").hexdigest()
    md5_room = hashlib.md5(b"room123@chatroom").hexdigest()

    def msg_tables(table, rows):
        return {"Name2Id": {"sql": "CREATE TABLE Name2Id (user_name TEXT)",
                            "rows": [(1, ("wxid_alice",)), (2, ("wxid_test",))]},
                table: {"sql": "CREATE TABLE %s (%s)" % (table, MSG_COLS), "rows": rows}}

    make("contact/contact.db", {
        "contact": {"sql": "CREATE TABLE contact (username TEXT, nick_name TEXT, remark TEXT, alias TEXT)",
                    "rows": [(1, ("wxid_test", "我自己", "", "me")),
                             (2, ("wxid_alice", "爱丽丝", "Alice备注", "alice")),
                             (3, ("room123@chatroom", "测试群", "", ""))]}},
        hashlib.sha256(b"contact-key").digest(), bytes(range(16)))

    make("session/session.db", {
        "SessionTable": {"sql": "CREATE TABLE SessionTable (username TEXT, unread_count INTEGER, "
                                "summary TEXT, last_timestamp INTEGER, last_msg_sender TEXT, "
                                "last_sender_display_name TEXT, is_hidden INTEGER, sort_timestamp INTEGER)",
                         "rows": [(1, ("wxid_alice", 2, "你好", 1700000000, "wxid_alice", "爱丽丝", 0, 1700000000)),
                                  (2, ("room123@chatroom", 0, "[图片]", 1699990000, "wxid_alice", "爱丽丝", 0, 1699990000))]}},
        hashlib.sha256(b"session-key").digest(), bytes(range(16, 32)))

    # message_0：主库有 seq 1/2；seq 3 只提交在 WAL 里
    three = msg_tables("Msg_" + md5_alice,
                       [_row(1, 1, "第一条"), _row(2, 2, "第二条"), _row(3, 3, "WAL里的新消息")])
    tmp = os.path.join(acct, "message", "_tmp3.db")
    write_db(tmp, three, header_template=HDR)
    src = open(tmp, "rb").read()
    os.unlink(tmp)
    make("message/message_0.db",
         msg_tables("Msg_" + md5_alice, [_row(1, 1, "第一条"), _row(2, 2, "第二条")]),
         hashlib.sha256(b"msg0-key").digest(), bytes(range(32, 48)),
         wal_frames=[(3, src[2 * PAGE: 3 * PAGE])])

    # message_1：同一会话的更早分片 + 只存在于本分片的群表
    t1 = msg_tables("Msg_" + md5_alice, [_row(10, 100, "分片1里的旧消息")])
    t1["Msg_" + md5_room] = {"sql": "CREATE TABLE Msg_%s (%s)" % (md5_room, MSG_COLS),
                             "rows": [_row(1, 5, "wxid_alice: 群消息")]}
    make("message/message_1.db", t1, hashlib.sha256(b"msg1-key").digest(), bytes(range(48, 64)))

    with open(os.path.join(acct, "migrate", "unspportmsg.db"), "wb") as f:
        f.write(b"\x00" * PAGE)
    return {"account_dir": os.path.dirname(acct), "keys": keys}


class ReadMessagesTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="rm_test_")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.root, ignore_errors=True))
        self.info = build_account(self.root)
        self.ddb = rm.DecryptedDB(self.info["account_dir"], self.info["keys"],
                                  workdir=os.path.join(self.root, "wd"))
        self.reader = rm.MessageReader(self.ddb)

    def tearDown(self):
        self.ddb.close()

    def test_all_dbs_keyed(self):
        self.assertEqual(set(self.ddb.keyed), {
            "contact/contact.db", "session/session.db",
            "message/message_0.db", "message/message_1.db"})

    def test_wrong_keys_rejected(self):
        bad = {rel: bytes(32) for rel in self.info["keys"]}
        ddb = rm.DecryptedDB(self.info["account_dir"], bad, workdir=os.path.join(self.root, "wd_bad"))
        self.assertEqual(ddb.keyed, {})

    def test_contacts_and_sessions(self):
        nicks = self.reader.nickname_map()
        self.assertEqual(nicks["wxid_alice"], "Alice备注")
        self.assertEqual(self.reader.resolve_chat("爱丽丝"), "wxid_alice")
        self.assertEqual(self.reader.group_name_to_id("测试群"), "room123@chatroom")
        sessions = self.reader.get_sessions()
        self.assertEqual(sessions[0]["username"], "wxid_alice")
        self.assertEqual(sessions[0]["unread"], 2)

    def test_shard_merge_and_wal_frame(self):
        msgs = self.reader.get_messages("wxid_alice", limit=10)
        self.assertEqual([m["sort_seq"] for m in msgs], [100, 3, 2, 1])
        self.assertEqual(msgs[0]["content"], "分片1里的旧消息")
        self.assertTrue(msgs[0]["shard"].endswith("message_1.db"))
        self.assertEqual(msgs[1]["content"], "WAL里的新消息")
        self.assertEqual(msgs[1]["sender"], "wxid_alice")

    def test_merged_cache_passes_quick_check(self):
        # 先经 reader 打开该库，确保解密缓存已生成
        self.reader.get_messages("wxid_alice", limit=1)
        cached = os.path.join(self.ddb.workdir, "message__message_0.db")
        c = sqlite3.connect(cached)
        try:
            self.assertTrue(all(str(r[0]).strip() == "ok"
                                for r in c.execute("PRAGMA quick_check")))
        finally:
            c.close()

    def test_new_messages_since(self):
        new = self.reader.get_new_messages("wxid_alice", since_seq=2)
        self.assertEqual([m["sort_seq"] for m in new], [3, 100])

    def test_group_table(self):
        room = self.reader.get_messages("room123@chatroom")
        self.assertEqual(room[0]["sender"], "wxid_alice")

    def test_list_chats_counts(self):
        chats = self.reader.list_chats()
        alice = next(c for c in chats if c["username"] == "wxid_alice")
        self.assertEqual(alice["message_count"], 4)

    def test_listener_watermark_advances(self):
        """监听到只提交在 WAL 里的新消息：回调触发、水位推进并落盘。"""
        got, done = [], threading.Event()
        lst = rm.Listener(self.reader, interval=0.1,
                          watermark_file=os.path.join(self.root, "wm.json"))
        lst.add_listener("wxid_alice", lambda m, l: (got.append(m), done.set()))
        self.assertEqual(lst.watermark()["wxid_alice"], 100)

        # 构造 message_0 的下一版主库（含 seq=101 的新行），把它的 Msg 叶子页
        # 作为一条已提交 WAL 帧写入，然后触碰主库签名触发重建。
        acct = os.path.join(self.info["account_dir"], "db_storage")
        md5 = hashlib.md5(b"wxid_alice").hexdigest()
        tables = {"Name2Id": {"sql": "CREATE TABLE Name2Id (user_name TEXT)",
                              "rows": [(1, ("wxid_alice",)), (2, ("wxid_test",))]},
                  "Msg_" + md5: {"sql": "CREATE TABLE Msg_%s (%s)" % (md5, MSG_COLS),
                                 "rows": [_row(1, 1, "第一条"), _row(2, 2, "第二条"),
                                          _row(3, 3, "WAL里的新消息"),
                                          _row(4, 101, "监听到的新消息")]}}
        tmp = os.path.join(acct, "message", "_next.db")
        write_db(tmp, tables, header_template=HDR)
        src = open(tmp, "rb").read()
        os.unlink(tmp)
        key = self.info["keys"]["message/message_0.db"]
        salt = bytes(range(32, 48))
        with open(os.path.join(acct, "message", "message_0.db") + "-wal", "wb") as f:
            f.write(make_wal([(3, src[2 * PAGE: 3 * PAGE])], key, salt))
        os.utime(os.path.join(acct, "message", "message_0.db"), None)

        lst.start()
        self.assertTrue(done.wait(5), "listener did not fire")
        time.sleep(0.3)
        lst.stop()
        self.assertEqual(got[0]["content"], "监听到的新消息")
        self.assertEqual(got[0]["sort_seq"], 101)
        self.assertEqual(lst.watermark()["wxid_alice"], 101)
        with open(os.path.join(self.root, "wm.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["wxid_alice"], 101)


class MediaHelpersTests(unittest.TestCase):
    """媒体辅助函数：md5 解析、缓存定位、V2 解密结构。"""

    def test_packed_md5_extracts_cache_filename(self):
        # 4.x 新版：packed_info_data 内嵌 protobuf，md5 即缓存文件名
        packed = bytes.fromhex(
            "080110021a22222036316435346166663338366434383763313538346662383337363937383666325800")
        self.assertEqual(rm._packed_md5(packed), "61d54aff386d487c1584fb83769786f2")

    def test_packed_md5_rejects_garbage(self):
        self.assertIsNone(rm._packed_md5(b"\x00" * 10))
        self.assertIsNone(rm._packed_md5(None))

    def test_image_md5_from_xml(self):
        xml = (b'<?xml version="1.0"?><msg><img aeskey="k" '
               b'md5="ABCDEF0123456789abcdef0123456789"/></msg>')
        self.assertEqual(rm._image_md5(xml), "abcdef0123456789abcdef0123456789")

    def test_find_image_supports_both_naming_schemes(self):
        root = tempfile.mkdtemp(prefix="rm_media_")
        self.addCleanup(lambda: __import__("shutil").rmtree(root, ignore_errors=True))
        acct = os.path.join(root, "acct")
        chat = hashlib.md5(b"filehelper").hexdigest()
        img_dir = os.path.join(acct, "msg", "attach", chat, "2026-12", "Img")
        os.makedirs(img_dir)
        md5 = "a" * 32
        open(os.path.join(img_dir, md5 + ".dat"), "wb").write(b"x")
        open(os.path.join(img_dir, md5 + "_t.dat"), "wb").write(b"x")
        open(os.path.join(img_dir, "7_1796608502.dat"), "wb").write(b"x")
        open(os.path.join(img_dir, "7_1796608502_t.dat"), "wb").write(b"x")

        class _DB:
            account_dir = acct
            workdir = os.path.join(root, "wd")

        media = rm.MediaReader.__new__(rm.MediaReader)
        media.db = _DB()
        found = media.find_image("filehelper", md5, local_id=7)
        self.assertTrue(found["mid"].endswith(md5 + ".dat"))
        self.assertTrue(found["thumb"].endswith(md5 + "_t.dat"))

    def test_v2_requires_aes_key(self):
        """V2 首块 AES、尾部 XOR：无 AES key 时应明确报错而不是吐乱码。"""
        aes_size, xor_size = 1024, 64
        data = bytearray()
        data += rm.IMG_V2_MAGIC
        data += struct.pack("<LL", aes_size, xor_size)
        data += b"\x01"
        data += b"\x00" * aes_size          # AES 密文占位
        data += b"\x00" * 16                # 原样中段
        data += bytes((i ^ 0x5A) for i in range(xor_size))   # XOR 尾

        media = rm.MediaReader.__new__(rm.MediaReader)
        media._xor_key = 0x5A
        media._cfg_dword = None
        media._image_key = None
        with self.assertRaises(rm.MediaKeyUnavailable):
            media._decrypt_v2(bytes(data), "fake.dat")


class XmlMediaParsingTests(unittest.TestCase):
    """图片/语音 XML → 结构化字段；content 只留一行摘要。"""

    IMG_XML = (
        '<?xml version="1.0"?>\n<msg>\n\t<img aeskey="6DF400E3685E2F167B05CC8519FDB74C" '
        'encryver="1" cdnthumblength="18202" cdnthumbheight="210" cdnthumbwidth="157" '
        'length="385689" md5="3630AEF250E2C4D54E78E2DA5A88D458" '
        'originsourcemd5="e20c5b592b224f814dee77f4d75532b3" '
        'hevc_mid_size="385689" />\n</msg>'
    )
    VOICE_XML = (
        '<msg><voicemsg endflag="1" voiceformat="4" voicelength="2120" '
        'length="3795" bufid="0" aeskey="b916361fb11536f5098ff3f38ff62cc0" '
        'voicemd5="" clientmsgid="abc" /></msg>'
    )

    def test_image_xml_fields(self):
        meta = rm.parse_image_xml(self.IMG_XML)
        self.assertEqual(meta["length"], 385689)
        self.assertEqual(meta["cdnthumbwidth"], 157)
        self.assertEqual(meta["cdnthumbheight"], 210)
        self.assertEqual(meta["md5"], "3630aef250e2c4d54e78e2da5a88d458")
        self.assertEqual(meta["aeskey"], "6df400e3685e2f167b05cc8519fdb74c")

    def test_voice_xml_fields(self):
        meta = rm.parse_voice_xml(self.VOICE_XML)
        self.assertEqual(meta["voicelength"], 2120)
        self.assertEqual(meta["length"], 3795)
        self.assertEqual(meta["voiceformat"], 4)

    def test_non_media_xml_returns_empty(self):
        self.assertEqual(rm.parse_image_xml("<msg><appmsg><title>x</title></appmsg></msg>"), {})
        self.assertEqual(rm.parse_image_xml(""), {})
        self.assertEqual(rm.parse_voice_xml("<msg></msg>"), {})

    def test_decompress_zstd_passthrough(self):
        self.assertEqual(rm._decompress_zstd(b"plain text"), b"plain text")
        self.assertEqual(rm._decompress_zstd(b""), b"")

    def test_jpeg_like_rejects_random_bytes(self):
        """假密钥解出的随机字节不能被当成图片（会静默导出乱码文件）。"""
        good_jfif = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\x00" * 8
        good_exif = b"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00" + b"\x00" * 4
        png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8
        self.assertTrue(rm._jpeg_like(good_jfif))
        self.assertTrue(rm._jpeg_like(good_exif))
        self.assertTrue(rm._jpeg_like(png))
        # 只有 FFD8FF 前缀、后面是噪声 → 必须判否
        self.assertFalse(rm._jpeg_like(b"\xff\xd8\xff" + os.urandom(24)))
        self.assertFalse(rm._jpeg_like(os.urandom(32)))
        self.assertFalse(rm._jpeg_like(b""))

    def test_wxgf_is_recognized_but_needs_conversion(self):
        """wxgf 通过图片头校验，但它不是 JPEG，必须靠 ffmpeg 转码。"""
        wxgf = b"wxgf" + b"\x00" * 28
        self.assertTrue(rm._jpeg_like(wxgf))          # 容器头合法
        self.assertEqual(wxgf[:3] != b"\xff\xd8\xff", True)  # 但不是 JPEG
        # 抽 HEVC：容器里没有 NALU 起始码时返回 None
        self.assertIsNone(rm._extract_hevc(b"wxgf" + b"\x00" * 10))
        self.assertEqual(rm._extract_hevc(b"wxgf\x00\x00\x00\x01\x40"), b"\x00\x00\x00\x01\x40")

    def test_validate_key_rejects_wrong_key(self):
        """错 key 解探针必须判否——这是防止"假密钥导出乱码"的最后一道闸。"""
        media = rm.MediaReader.__new__(rm.MediaReader)
        media._probe = bytes(range(16))
        self.assertFalse(media.validate_key("0" * 16))

    def test_strip_silk_header(self):
        """微信 SILK 多一个 0x02 封装头，解码器只认标准头。"""
        std = b"#!SILK_V3\x12\x00"
        self.assertEqual(rm._strip_silk_header(b"\x02" + std), std)
        self.assertEqual(rm._strip_silk_header(std), std)          # 已是标准头则不动
        self.assertEqual(rm._strip_silk_header(b"other"), b"other")

    def test_silk_to_wav_roundtrip(self):
        """pilk 可用时，微信 .silk 应能转成有效 WAV（16bit 单声道 24kHz）。"""
        try:
            import pilk  # noqa: F401
        except ImportError:
            self.skipTest("未安装 pilk")
        import struct
        import tempfile
        import wave
        import math
        import struct
        fd, pcm = tempfile.mkstemp(suffix=".pcm")
        os.close(fd)
        self.addCleanup(lambda: os.path.exists(pcm) and os.remove(pcm))
        # 0.1s 的 440Hz 正弦波（24000Hz 16bit 单声道）
        with open(pcm, "wb") as f:
            for i in range(2400):
                f.write(struct.pack("<h", int(8000 * math.sin(2 * math.pi * 440 * i / 24000))))
        fd, silk = tempfile.mkstemp(suffix=".silk")
        os.close(fd)
        self.addCleanup(lambda: os.path.exists(silk) and os.remove(silk))
        pilk.encode(pcm, silk, 24000)
        # 模拟微信的封装头
        data = open(silk, "rb").read()
        with open(silk, "wb") as f:
            f.write(b"\x02" + data)
        wav = silk[:-5] + ".wav"
        self.addCleanup(lambda: os.path.exists(wav) and os.remove(wav))
        out = rm.silk_to_wav(silk, wav)
        self.assertEqual(out, wav)
        w = wave.open(wav)
        try:
            self.assertEqual((w.getnchannels(), w.getsampwidth(), w.getframerate()),
                             (1, 2, 24000))
            self.assertGreater(w.getnframes(), 0)
        finally:
            w.close()

    def test_load_image_seed_prefers_cli(self):
        class Args:
            cfg_dword = 99
        ddb = rm.DecryptedDB.__new__(rm.DecryptedDB)
        ddb.keys = {rm._IMAGE_SEED_KEY: b'{"cfg_dword": 7, "image_digest": null}'}
        self.assertEqual(rm._load_image_seed(ddb, Args())["cfg_dword"], 99)
        class Args2:
            cfg_dword = None
        self.assertEqual(rm._load_image_seed(ddb, Args2())["cfg_dword"], 7)


if __name__ == "__main__":
    unittest.main()
