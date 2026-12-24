# -*- coding: utf-8 -*-
"""
数据库安全核查引擎（自研协议客户端：Redis RESP / PostgreSQL v3 / MySQL 4.1+）

零第三方依赖：仅标准库 socket/ssl/hashlib/hmac + pycryptodome（RSA-OAEP）。
能力：
    - 连接认证：Redis AUTH / PG md5+SCRAM-SHA-256 / MySQL
      mysql_native_password + caching_sha2_password（fast + RSA 全认证）
    - 存储侧敏感检测：枚举库表 → 抽样 → 复用 sensitive_scanner 规则
    - 数据库安全配置现查（B）：账号权限/审计开关/密码策略
    - 弱口令验证（N2）：按服务类型尝试字典
安全约束：仅执行只读查询；所有结果打码；调用方须携带书面授权。
"""

import hashlib
import hmac
import os
import socket
import ssl
import struct
import base64
import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("dsra.dbprobe")

PROBE_TIMEOUT = 6.0
MAX_TABLES = 50
MAX_SAMPLE_ROWS = 20
MAX_REDIS_KEYS = 500
MAX_TEXT = 4000


class DBCredentialsError(Exception):
    pass


# ============================================================
# 通用 socket 读取
# ============================================================
class _Sock:
    def __init__(self, host: str, port: int, timeout: float = PROBE_TIMEOUT,
                 use_tls: bool = False):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        if use_tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.sock = ctx.wrap_socket(self.sock, server_hostname=host)
        self._buf = b""

    def recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("连接被关闭")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def read_until(self, suffix: bytes) -> bytes:
        while suffix not in self._buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("连接被关闭")
            self._buf += chunk
        idx = self._buf.index(suffix) + len(suffix)
        out, self._buf = self._buf[:idx], self._buf[idx:]
        return out

    def send(self, data: bytes):
        self.sock.sendall(data)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


# ============================================================
# Redis（RESP）
# ============================================================
class RedisClient:
    def __init__(self, host: str, port: int, password: str = None,
                 username: str = None, use_tls: bool = False):
        self._s = _Sock(host, port, use_tls=use_tls)
        self._username = username
        self._password = password

    def _read_reply(self) -> Any:
        line = self._s.read_until(b"\r\n")
        t, body = line[:1], line[1:-2]
        if t == b"+":
            return body.decode(errors="replace")
        if t == b"-":
            raise DBCredentialsError(body.decode(errors="replace"))
        if t == b":":
            return int(body)
        if t == b"$":
            n = int(body)
            if n < 0:
                return None
            data = self._s.recv_exact(n + 2)
            return data[:-2]
        if t == b"*":
            n = int(body)
            if n < 0:
                return None
            return [self._read_reply() for _ in range(n)]
        raise DBCredentialsError(f"非预期 RESP 响应: {line[:60]!r}")

    def _cmd(self, *args) -> Any:
        parts = [f"*{len(args)}\r\n".encode()]
        for a in args:
            b = str(a).encode()
            parts.append(b"$%d\r\n%s\r\n" % (len(b), b))
        self._s.send(b"".join(parts))
        return self._read_reply()

    def login(self):
        if self._password:
            if self._username:
                self._cmd("AUTH", self._username, self._password)
            else:
                self._cmd("AUTH", self._password)
        self._cmd("PING")

    def scan_keys(self, limit: int = MAX_REDIS_KEYS) -> List[bytes]:
        keys: List[bytes] = []
        cursor = "0"
        while True:
            reply = self._cmd("SCAN", cursor, "COUNT", 100)
            if not isinstance(reply, list) or len(reply) != 2:
                break
            cursor = reply[0].decode() if isinstance(reply[0], bytes) else str(reply[0])
            batch = reply[1] or []
            keys.extend([k for k in batch if isinstance(k, bytes)])
            if cursor == "0" or len(keys) >= limit:
                break
        return keys[:limit]

    def read_value(self, key: bytes) -> str:
        try:
            ktype = self._cmd("TYPE", key)
            if ktype in ("string",):
                v = self._cmd("GET", key)
                return v.decode(errors="replace") if isinstance(v, bytes) else ""
            if ktype in ("hash",):
                v = self._cmd("HGETALL", key)
                if isinstance(v, list):
                    return " ".join(
                        x.decode(errors="replace") if isinstance(x, bytes) else str(x)
                        for x in v)
            if ktype in ("list", "set", "zset"):
                v = self._cmd("SCAN", "0", "MATCH", "*", "COUNT", 1) if False else None
                # list/set 用 LRANGE/SSRANGE 限量读取
                if ktype == "list":
                    items = self._cmd("LRANGE", key, 0, 10)
                elif ktype == "set":
                    items = self._cmd("SRANGE", key, 0, 10) if False else self._cmd("SMEMBERS", key)
                else:
                    items = self._cmd("ZRANGE", key, 0, 10, "WITHSCORES")
                if isinstance(items, list):
                    items = items[:22]
                    return " ".join(
                        x.decode(errors="replace") if isinstance(x, bytes) else str(x)
                        for x in items)
        except Exception:
            return ""
        return ""

    def info(self) -> Dict[str, str]:
        text = self._cmd("INFO")
        out = {}
        if isinstance(text, str):
            for line in text.splitlines():
                if ":" in line and not line.startswith("#"):
                    k, v = line.split(":", 1)
                    out[k.strip()] = v.strip()
        return out

    def close(self):
        self._s.close()


# ============================================================
# PostgreSQL（v3 协议）
# ============================================================
class PGClient:
    def __init__(self, host: str, port: int, user: str, password: str,
                 database: str = "postgres", use_tls: bool = True):
        self._user = user
        self._password = password or ""
        self._database = database
        self._host = host
        raw = _Sock(host, port)
        # 尝试 SSLRequest 协商（'S' 则 TLS）
        if use_tls:
            try:
                raw.send(struct.pack("!ii", 8, 80877103))
                resp = raw.recv_exact(1)
                if resp == b"S":
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    raw.sock = ctx.wrap_socket(raw.sock, server_hostname=host)
            except Exception:
                pass  # 服务器不支持 SSL，回退明文
        self._s = raw

    # ---- 低层消息 ----
    def _msg(self, mtype: bytes, payload: bytes):
        self._s.send(mtype + struct.pack("!i", len(payload) + 4) + payload)

    def _read_msg(self) -> Tuple[bytes, bytes]:
        head = self._s.recv_exact(5)
        mtype = head[:1]
        length = struct.unpack("!i", head[1:])[0]
        body = self._s.recv_exact(length - 4) if length > 4 else b""
        return mtype, body

    # ---- 认证 ----
    def login(self, scram_allowed: bool = True):
        params = b"user\x00" + self._user.encode() + b"\x00"
        params += b"database\x00" + self._database.encode() + b"\x00"
        params += b"client_encoding\x00UTF8\x00\x00"
        payload = struct.pack("!i", 196608) + params
        self._s.send(struct.pack("!i", len(payload) + 4) + payload)

        scram_state = None
        while True:
            mtype, body = self._read_msg()
            if mtype in (b"R",):
                code = struct.unpack("!i", body[:4])[0]
                if code == 0:       # AuthenticationOk
                    continue
                if code == 3:       # cleartext
                    self._msg(b"p", self._password.encode() + b"\x00")
                    continue
                if code == 5:       # md5
                    salt = body[4:8]
                    inner = hashlib.md5((self._password + self._user).encode()).hexdigest().encode()
                    outer = hashlib.md5(inner + salt).hexdigest()
                    self._msg(b"p", b"md5" + outer.encode() + b"\x00")
                    continue
                if code == 10 and scram_allowed:  # SASL
                    mechs = body[4:].split(b"\x00")
                    if b"SCRAM-SHA-256" not in mechs:
                        raise DBCredentialsError("服务器要求不支持的 SASL 机制")
                    nonce = base64.b64encode(os.urandom(18)).decode()
                    client_first_bare = f"n=,r={nonce}"
                    first = ("n,," + client_first_bare).encode()
                    self._msg(b"p", b"SCRAM-SHA-256\x00" + struct.pack("!i", len(first)) + first)
                    scram_state = {"nonce": nonce, "client_first_bare": client_first_bare}
                    continue
                if code == 11 and scram_state is not None:  # SASLContinue
                    server_first = body[4:].decode()
                    attrs = dict(kv.split("=", 1) for kv in server_first.split(",") if "=" in kv)
                    salt = base64.b64decode(attrs["s"])
                    iter_count = int(attrs["i"])
                    server_nonce = attrs["r"]
                    if not server_nonce.startswith(scram_state["nonce"]):
                        raise DBCredentialsError("SCRAM nonce 校验失败")
                    salted = hashlib.pbkdf2_hmac("sha256", self._password.encode(),
                                                 salt, iter_count, 32)
                    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
                    stored_key = hashlib.sha256(client_key).digest()
                    final_bare = f"c=biws,r={server_nonce}"
                    auth_msg = (scram_state["client_first_bare"] + ","
                                + server_first + "," + final_bare).encode()
                    client_sig = hmac.new(stored_key, auth_msg, hashlib.sha256).digest()
                    proof = bytes(a ^ b for a, b in zip(client_key, client_sig))
                    final = (final_bare + ",p=" + base64.b64encode(proof).decode()).encode()
                    self._msg(b"p", final)
                    scram_state["server_key"] = hmac.new(
                        salted, b"Server Key", hashlib.sha256).digest()
                    scram_state["auth_msg"] = auth_msg
                    continue
                if code == 12:  # SASLFinal
                    continue
                raise DBCredentialsError(f"不支持的认证方式 code={code}")
            if mtype == b"E":
                raise DBCredentialsError(self._parse_error(body))
            if mtype == b"Z":  # ReadyForQuery
                return
            # 其他（ParameterStatus / BackendKeyData 等）忽略

    @staticmethod
    def _parse_error(body: bytes) -> str:
        parts = body.split(b"\x00")
        for p in parts:
            if p[:1] == b"M":
                return p[1:].decode(errors="replace")
        return "未知错误"

    # ---- 简单查询 ----
    def query(self, sql: str) -> List[List[str]]:
        self._msg(b"Q", sql.encode() + b"\x00")
        rows: List[List[str]] = []
        while True:
            mtype, body = self._read_msg()
            if mtype == b"D":
                n = struct.unpack("!h", body[:2])[0]
                idx = 2
                row = []
                for _ in range(n):
                    ln = struct.unpack("!i", body[idx:idx + 4])[0]
                    idx += 4
                    if ln < 0:
                        row.append("")
                    else:
                        row.append(body[idx:idx + ln].decode(errors="replace"))
                        idx += ln
                rows.append(row)
            elif mtype == b"E":
                raise DBCredentialsError(self._parse_error(body))
            elif mtype == b"Z":
                return rows
            # T(行描述)/C/I/N/S 等跳过

    def close(self):
        try:
            self._msg(b"X", b"")
        except Exception:
            pass
        self._s.close()


# ============================================================
# MySQL（4.1+ 协议）
# ============================================================
class MySQLClient:
    CLIENT_LONG_PASSWORD = 0x00000001
    CLIENT_CONNECT_WITH_DB = 0x00000008
    CLIENT_PROTOCOL_41 = 0x00000200
    CLIENT_SECURE_CONNECTION = 0x00008000
    CLIENT_PLUGIN_AUTH = 0x00080000
    CLIENT_PLUGIN_AUTH_LENENC = 0x00200000

    def __init__(self, host: str, port: int, user: str, password: str,
                 database: str = None, use_tls: bool = False):
        self._user = user
        self._password = password or ""
        self._database = database
        self._s = _Sock(host, port, use_tls=use_tls)
        self._seq = 0

    # ---- 包读写 ----
    def _read_packet(self) -> bytes:
        head = self._s.recv_exact(4)
        length = head[0] | (head[1] << 8) | (head[2] << 16)
        self._seq = head[3] + 1
        return self._s.recv_exact(length)

    def _write_packet(self, payload: bytes):
        head = struct.pack("<I", len(payload))[:3] + bytes([self._seq & 0xFF])
        self._s.send(head + payload)
        self._seq = (self._seq + 1) & 0xFF

    # ---- 登录 ----
    def login(self):
        pkt = self._read_packet()
        if pkt[:1] == b"\xff":
            raise DBCredentialsError("服务器拒绝连接")
        pos = 1
        end = pkt.index(b"\x00", pos)
        server_version = pkt[pos:end].decode(errors="replace")
        pos = end + 1 + 4  # 跳 thread id
        auth1 = pkt[pos:pos + 8]
        pos += 9  # +filler
        cap_low = struct.unpack("<H", pkt[pos:pos + 2])[0]
        pos += 2
        if pos < len(pkt):
            pos += 1  # charset
            pos += 2  # status
            cap_high = struct.unpack("<H", pkt[pos:pos + 2])[0]
            pos += 2
            auth_data_len = pkt[pos] if pos < len(pkt) else 0
            pos += 1 + 10
            cap = cap_low | (cap_high << 16)
            auth2_len = max(13, auth_data_len - 8) if (cap & self.CLIENT_PLUGIN_AUTH) else 13
            auth2 = pkt[pos:pos + auth2_len]
            pos += auth2_len
            plugin = ""
            if cap & self.CLIENT_PLUGIN_AUTH and pos < len(pkt):
                end = pkt.find(b"\x00", pos)
                plugin = pkt[pos:end if end > 0 else len(pkt)].decode(errors="replace")
        else:
            cap = self.CLIENT_LONG_PASSWORD | self.CLIENT_PROTOCOL_41
            auth2, plugin = b"", "mysql_native_password"

        # 注意：scramble 由 8+12 字节组成，中间可能含 0x00，禁止过滤空字节
        nonce = (auth1 + auth2)[:20]
        if not plugin:
            plugin = "mysql_native_password"

        caps = (self.CLIENT_LONG_PASSWORD | self.CLIENT_PROTOCOL_41
                | self.CLIENT_SECURE_CONNECTION | self.CLIENT_PLUGIN_AUTH)
        if self._database:
            caps |= self.CLIENT_CONNECT_WITH_DB

        auth_payload = self._auth_response(plugin, nonce)

        payload = struct.pack("<I", caps)
        payload += struct.pack("<I", 0x01000000)  # max packet
        payload += b"\x21"                        # charset: utf8_general_ci
        payload += b"\x00" * 23
        payload += self._user.encode() + b"\x00"
        payload += bytes([len(auth_payload)]) + auth_payload
        if self._database:
            payload += self._database.encode() + b"\x00"
        payload += plugin.encode() + b"\x00"
        self._write_packet(payload)

        # 认证结果循环（caching_sha2 可能多轮）
        while True:
            resp = self._read_packet()
            if not resp:
                raise DBCredentialsError("空响应")
            head = resp[0]
            if head == 0x00:      # OK
                return
            if head == 0xFF:      # ERR
                raise DBCredentialsError(self._parse_err(resp))
            if head == 0xFE:      # Auth switch
                pos = 1
                end = resp.index(b"\x00", pos)
                new_plugin = resp[pos:end].decode(errors="replace")
                new_nonce = resp[end + 1:][:20]
                self._write_packet(self._auth_response(new_plugin, new_nonce))
                continue
            if head == 0x01:      # AuthMoreData
                data = resp[1:]
                if data[:1] == b"\x03":   # fast auth success
                    continue
                if data[:1] == b"\x04":   # full auth: 请求公钥后 RSA 加密
                    self._write_packet(b"\x02")
                    key_pkt = self._read_packet()
                    if key_pkt[:1] == b"\x01":
                        pem = key_pkt[1:]
                    else:
                        pem = key_pkt
                    self._write_packet(self._rsa_encrypt_password(pem, nonce))
                    continue
                if plugin == "caching_sha2_password" and data[:1] == b"\x01":
                    continue
                continue
            raise DBCredentialsError(f"非预期包类型 0x{head:02x}")

    def _auth_response(self, plugin: str, nonce: bytes) -> bytes:
        pw = self._password.encode()
        if plugin == "caching_sha2_password":
            stage1 = hashlib.sha256(pw).digest()
            stage2 = hashlib.sha256(stage1).digest()
            stage3 = hashlib.sha256(stage2 + nonce).digest()
            return bytes(a ^ b for a, b in zip(stage1, stage3))
        if plugin == "mysql_native_password":
            stage1 = hashlib.sha1(pw).digest()
            stage2 = hashlib.sha1(stage1).digest()
            token = hashlib.sha1(nonce + stage2).digest()
            return bytes(a ^ b for a, b in zip(stage1, token))
        # 其他插件：发送明文（仅 TLS 场景安全，此处仅作兼容尝试）
        return pw + b"\x00"

    def _rsa_encrypt_password(self, pem: bytes, nonce: bytes) -> bytes:
        from Crypto.PublicKey import RSA
        from Crypto.Cipher import PKCS1_OAEP
        from Crypto.Hash import SHA1  # noqa: F401  (OAEP 默认 SHA1)
        try:
            pem_text = pem.decode(errors="ignore").strip("\x00")
            pub = RSA.import_key(pem_text)
        except Exception as e:
            raise DBCredentialsError(f"服务器公钥解析失败: {e}")
        plain = (self._password + "\x00").encode()
        scrambled = bytes(
            b ^ nonce[i % len(nonce)] for i, b in enumerate(plain))
        cipher = PKCS1_OAEP.new(pub)
        return cipher.encrypt(scrambled)

    @staticmethod
    def _parse_err(pkt: bytes) -> str:
        code = struct.unpack("<H", pkt[1:3])[0]
        if pkt[3:4] == b"#":
            msg = pkt[8:]
        else:
            msg = pkt[3:]
        return f"[{code}] {msg.decode(errors='replace')}"

    # ---- 查询（text protocol）----
    def query(self, sql: str) -> List[List[str]]:
        self._seq = 0
        self._write_packet(b"\x03" + sql.encode() + b"\x00")
        first = self._read_packet()
        if first[:1] == b"\xff":
            raise DBCredentialsError(self._parse_err(first))
        if first[:1] == b"\x00":  # OK（无结果集）
            return []
        # 列数
        col_count = first[0]
        for _ in range(col_count):
            self._read_packet()  # 列定义
        # EOF 或 OK 分隔
        sep = self._read_packet()
        if not (sep[:1] in (b"\xfe", b"\x00") and len(sep) < 9):
            # 无 EOF（deprecate EOF）：sep 就是第一行数据
            rows = [self._parse_row(sep)]
        else:
            rows = []
        while True:
            pkt = self._read_packet()
            if pkt[:1] == b"\xfe" and len(pkt) < 9:
                break
            if pkt[:1] == b"\xff":
                raise DBCredentialsError(self._parse_err(pkt))
            rows.append(self._parse_row(pkt))
        return rows

    @staticmethod
    def _parse_row(pkt: bytes) -> List[str]:
        vals = []
        pos = 0
        n = len(pkt)
        while pos < n:
            ln = pkt[pos]
            pos += 1
            if ln == 0xFB:
                vals.append("")
                continue
            if ln < 0xFB:
                vals.append(pkt[pos:pos + ln].decode(errors="replace"))
                pos += ln
            elif ln == 0xFC:
                l = struct.unpack("<H", pkt[pos:pos + 2])[0]; pos += 2
                vals.append(pkt[pos:pos + l].decode(errors="replace")); pos += l
            elif ln == 0xFD:
                l = int.from_bytes(pkt[pos:pos + 3], "little"); pos += 3
                vals.append(pkt[pos:pos + l].decode(errors="replace")); pos += l
            else:
                l = struct.unpack("<Q", pkt[pos:pos + 8])[0]; pos += 8
                vals.append(pkt[pos:pos + l].decode(errors="replace")); pos += l
        return vals

    def close(self):
        try:
            self._seq = 0
            self._write_packet(b"\x01")
        except Exception:
            pass
        self._s.close()

# ============================================================
# 敏感检测 / 配置现查 / 弱口令（编排层）
# ============================================================
DEFAULT_WEAK_PASSWORDS = [
    "123456", "password", "12345678", "qwerty", "111111", "123123",
    "abc123", "admin", "admin123", "root", "root123", "P@ssw0rd",
    "Admin@123", "mysql", "postgres", "redis", "test", "test123",
    "123456789", "1qaz2wsx", "passw0rd", "letmein", "welcome",
]

SYSTEM_SCHEMAS_MYSQL = ("mysql", "information_schema", "performance_schema", "sys")


def _load_weak_list(rules_dir: str = None) -> List[str]:
    base = rules_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
    path = os.path.join(base, "weak_passwords.txt")
    words = list(DEFAULT_WEAK_PASSWORDS)
    try:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    w = line.strip()
                    if w and not w.startswith("#") and w not in words:
                        words.append(w)
    except OSError:
        pass
    return words[:200]


def _mask_value(val: str) -> str:
    val = (val or "").strip()
    if len(val) <= 4:
        return "*" * len(val)
    keep = max(1, len(val) // 6)
    return val[:keep] + "*" * (len(val) - keep - keep) + val[-keep:]


def connect_database(cfg: Dict[str, Any]):
    """按配置建立客户端连接（已认证）。cfg: kind/host/port/user/password/database/use_tls"""
    kind = (cfg.get("kind") or "mysql").lower()
    host = cfg.get("host") or "127.0.0.1"
    port = int(cfg.get("port") or {"mysql": 3306, "pg": 5432, "redis": 6379}[kind])
    pwd = cfg.get("password") or ""
    if kind == "mysql":
        cli = MySQLClient(host, port, cfg.get("user") or "root", pwd,
                          database=cfg.get("database"), use_tls=bool(cfg.get("use_tls")))
    elif kind in ("pg", "postgres", "postgresql"):
        cli = PGClient(host, port, cfg.get("user") or "postgres", pwd,
                       database=cfg.get("database") or "postgres",
                       use_tls=cfg.get("use_tls", True))
    elif kind == "redis":
        cli = RedisClient(host, port, pwd, cfg.get("user"),
                          use_tls=bool(cfg.get("use_tls")))
    else:
        raise DBCredentialsError(f"不支持的数据库类型: {kind}")
    cli.login()
    return cli


def _sensitive_scanners(patterns: List[Dict[str, Any]]):
    from sensitive_scanner import _PatternScanner
    return [_PatternScanner(p) for p in patterns]


def _scan_text(scanners, text: str, where: str) -> List[Dict[str, Any]]:
    """复用敏感扫描规则对单个字段内容做检测，返回命中摘要（基于命中增量）。"""
    hits = []
    for sc in scanners:
        before = sc.hits
        try:
            sc.feed(text, 0)
        except Exception:
            continue
        delta = sc.hits - before
        if delta > 0:
            spec = sc.spec
            hits.append({
                "rule_id": spec.get("id", ""),
                "name": spec.get("name", ""),
                "severity": spec.get("severity", "medium"),
                "match_count": delta,
                "samples": list(sc.samples[-3:]),
                "where": where,
            })
    return hits


def detect_storage_sensitive(cli, kind: str, patterns: List[Dict[str, Any]],
                             cancel_check: Optional[Callable[[], bool]] = None,
                             progress: Optional[Callable[[str], None]] = None,
                             max_tables: int = None, max_rows: int = None
                             ) -> Dict[str, Any]:
    """存储侧敏感数据检测（N1）：枚举表 → 抽样行 → 字段级规则匹配。"""
    max_tables = int(max_tables or MAX_TABLES)
    max_rows = int(max_rows or MAX_SAMPLE_ROWS)
    scanners = _sensitive_scanners(patterns)
    findings: List[Dict[str, Any]] = []
    scanned_tables = 0
    scanned_fields = 0

    def _emit(table: str, hits: List[Dict[str, Any]]):
        for h in hits:
            findings.append({
                "rule_id": f"DBSTOR-{h['rule_id']}",
                "severity": h["severity"],
                "title": f"数据库明文敏感存储：{h['name']}",
                "target_text": f"{kind}://{table}",
                "evidence_summary": (f"表 {table} 抽样字段命中 {h['name']} "
                                     f"{h['match_count']} 处，建议加密或脱敏存储"),
                "samples": h["samples"],
                "item_code": "2-2-1-004",
                "category": "数据存储安全",
            })

    try:
        if kind == "mysql":
            rows = cli.query(
                "SELECT table_schema, table_name FROM information_schema.tables "
                "WHERE table_schema NOT IN ('mysql','information_schema',"
                "'performance_schema','sys') AND table_type='BASE TABLE' "
                f"LIMIT {max_tables}")
            for schema, table in rows:
                if cancel_check and cancel_check():
                    break
                if progress:
                    progress(f"检测表 {schema}.{table}")
                scanned_tables += 1
                try:
                    sample = cli.query(
                        f"SELECT * FROM `{schema}`.`{table}` LIMIT {max_rows}")
                except DBCredentialsError:
                    continue
                hits_all = []
                for row in sample:
                    for cell in row:
                        if not cell:
                            continue
                        scanned_fields += 1
                        hits_all.extend(_scan_text(scanners, cell[:MAX_TEXT],
                                                   f"{schema}.{table}"))
                _merge = {}
                for h in hits_all:
                    key = h["rule_id"]
                    if key in _merge:
                        _merge[key]["match_count"] += h["match_count"]
                        _merge[key]["samples"] = (_merge[key]["samples"] + h["samples"])[:3]
                    else:
                        _merge[key] = h
                _emit(f"{schema}.{table}", list(_merge.values()))
        elif kind in ("pg", "postgres", "postgresql"):
            rows = cli.query(
                "SELECT schemaname, tablename FROM pg_tables "
                "WHERE schemaname NOT IN ('pg_catalog','information_schema') "
                f"LIMIT {max_tables}")
            for schema, table in rows:
                if cancel_check and cancel_check():
                    break
                if progress:
                    progress(f"检测表 {schema}.{table}")
                scanned_tables += 1
                try:
                    sample = cli.query(
                        f'SELECT * FROM "{schema}"."{table}" LIMIT {max_rows}')
                except DBCredentialsError:
                    continue
                hits_all = []
                for row in sample:
                    for cell in row:
                        if not cell:
                            continue
                        scanned_fields += 1
                        hits_all.extend(_scan_text(scanners, cell[:MAX_TEXT],
                                                   f"{schema}.{table}"))
                _merge = {}
                for h in hits_all:
                    key = h["rule_id"]
                    if key in _merge:
                        _merge[key]["match_count"] += h["match_count"]
                        _merge[key]["samples"] = (_merge[key]["samples"] + h["samples"])[:3]
                    else:
                        _merge[key] = h
                _emit(f"{schema}.{table}", list(_merge.values()))
        else:  # redis
            keys = cli.scan_keys()
            for key in keys:
                if cancel_check and cancel_check():
                    break
                scanned_tables += 1
                val = cli.read_value(key)
                if not val:
                    continue
                scanned_fields += 1
                hits = _scan_text(scanners, val[:MAX_TEXT],
                                  key.decode(errors="replace"))
                _emit(f"key:{key.decode(errors='replace')[:80]}", hits)
    finally:
        pass

    return {"findings": findings, "tables": scanned_tables,
            "fields": scanned_fields}


CONFIG_CHECKS = {
    "mysql": [
        ("DBCFG-MYSQL-ACCOUNTS",
         "查询高权限/远程账号",
         "SELECT user, host, Super_priv FROM mysql.user",
         lambda rows: [
             {"account": r[0], "host": r[1], "super": r[2]}
             for r in rows if len(r) >= 3
             and (r[1] == "%" or (r[2] or "").upper() == "Y")
         ],
         "存在可远程登录或超级权限数据库账号：{detail}（应最小化权限并限制来源主机）",
         "high", "2-2-1-002"),
        ("DBCFG-MYSQL-AUDIT",
         "核查审计/日志开关",
         "SHOW VARIABLES LIKE 'general_log'",
         lambda rows: rows,
         "general_log 状态：{detail}（建议开启或使用审计插件，满足 3-8 安全审计）",
         "low", "3-8-1-001"),
        ("DBCFG-MYSQL-PWDPOLICY",
         "核查密码策略变量",
         "SHOW VARIABLES LIKE 'validate_password%'",
         lambda rows: rows,
         "密码策略配置：{detail}（应启用复杂度与有效期策略，支撑 3-2-1-001）",
         "low", "3-2-1-001"),
    ],
    "pg": [
        ("DBCFG-PG-SUPERUSER",
         "查询超级用户账号",
         "SELECT rolname, rolsuper FROM pg_roles WHERE rolcanlogin",
         lambda rows: [r[0] for r in rows if len(r) >= 2 and (r[1] or "").upper() in ("T", "TRUE")],
         "存在可登录超级用户：{detail}（应分离管理角色，满足 3-2-2-004）",
         "medium", "3-2-2-004"),
        ("DBCFG-PG-AUDIT",
         "核查语句日志级别",
         "SHOW log_statement",
         lambda rows: rows,
         "log_statement 配置：{detail}（建议 all/ddl 以满足 3-8 安全审计）",
         "low", "3-8-1-001"),
    ],
    "redis": [
        ("DBCFG-REDIS-NOAUTH",
         "核查未授权访问",
         "PING",
         lambda rows: rows,
         "Redis 无需认证即可访问（未设置 requirepass，属未授权访问风险）",
         "high", "3-2-1-002"),
    ],
}


def check_database_config(cli, kind: str) -> List[Dict[str, Any]]:
    """数据库安全配置现查（B）：账号权限 / 审计开关 / 密码策略。"""
    findings = []
    for rule_id, title, sql, predicate, tpl, severity, item_code in CONFIG_CHECKS.get(kind, []):
        try:
            if kind == "redis":
                rows = [cli._cmd("PING")]
            else:
                rows = cli.query(sql)
        except Exception:
            continue
        try:
            detail = predicate(rows)
        except Exception:
            continue
        # 过滤低噪声：audit/pwd 变量返回全部值，仅当值为 OFF/空 时提示
        if rule_id.endswith(("AUDIT", "PWDPOLICY")):
            text = str(detail)
            if rule_id.endswith("AUDIT") and "OFF" not in text.upper():
                continue
            if rule_id.endswith("PWDPOLICY") and "validate_password" in text.lower():
                continue
        if not detail:
            continue
        findings.append({
            "rule_id": rule_id,
            "severity": severity,
            "title": title,
            "target_text": f"{kind}://{getattr(cli, '_host', '')}",
            "evidence_summary": tpl.format(detail=str(detail)[:300]),
            "samples": [],
            "item_code": item_code,
            "category": "数据库配置安全",
        })
    return findings


def test_weak_passwords(host: str, port: int, kind: str, user_candidates: List[str],
                        rules_dir: str = None,
                        cancel_check: Optional[Callable[[], bool]] = None,
                        progress: Optional[Callable[[str], None]] = None,
                        max_failures_per_user: int = 3,
                        meta: Dict[str, Any] = None
                        ) -> List[Dict[str, Any]]:
    """弱口令验证（N2）：组合用户名×字典尝试登录，成功后立即停止该账号。

    锁定保护（P0-3）：单账号连续失败达到 max_failures_per_user 即停止尝试，
    避免触发生产库账号锁定/告警（失败原因写入 meta["warnings"]）。
    """
    if meta is None:
        meta = {}
    meta.setdefault("attempts", 0)
    meta.setdefault("warnings", [])
    words = _load_weak_list(rules_dir)
    findings = []
    for user in user_candidates[:6]:
        failures = 0
        for pwd in words:
            if cancel_check and cancel_check():
                return findings
            if failures >= max_failures_per_user:
                msg = (f"账号 {user} 连续失败 {failures} 次，已停止尝试以避免锁定")
                if msg not in meta["warnings"]:
                    meta["warnings"].append(msg)
                break
            if progress:
                progress(f"尝试 {user} / {'*' * len(pwd)}")
            meta["attempts"] += 1
            try:
                connect_database({"kind": kind, "host": host, "port": port,
                                  "user": user, "password": pwd})
            except Exception as exc:
                text = str(exc).lower()
                if "locked" in text or "锁定" in str(exc):
                    meta["warnings"].append(f"账号 {user} 已处于锁定状态，停止尝试")
                    failures = max_failures_per_user
                else:
                    failures += 1
                continue
            findings.append({
                "rule_id": "WEAKPASS-001",
                "severity": "critical",
                "title": f"数据库存在弱口令：{kind} {user}",
                "target_text": f"{kind}://{host}:{port}",
                "evidence_summary": (f"{kind} 服务账号 {user} 使用弱口令可成功登录"
                                     f"（口令长度 {len(pwd)}，已打码），应立即整改并启用强口令策略"),
                "samples": [f"{user}/{'*' * len(pwd)}"],
                "item_code": "3-2-1-001",
                "category": "身份鉴别与访问控制",
            })
            break
    return findings


def probe_database(cfg: Dict[str, Any], patterns: List[Dict[str, Any]],
                   do_sensitive: bool = True, do_config: bool = True,
                   cancel_check: Optional[Callable[[], bool]] = None,
                   progress: Optional[Callable[[str], None]] = None,
                   sampling: Dict[str, Any] = None) -> Dict[str, Any]:
    """单库完整核查：连接 → 敏感检测 → 配置现查。连接失败仅返回错误，不抛异常。"""
    kind = (cfg.get("kind") or "mysql").lower()
    norm_kind = "pg" if kind.startswith("postgres") or kind == "pg" else kind
    report = {"kind": kind, "host": cfg.get("host"), "port": cfg.get("port"),
              "connected": False, "error": "", "findings": [],
              "tables": 0, "fields": 0, "readonly": None,
              "readonly_detail": "", "warnings": []}
    cli = None
    try:
        if progress:
            progress(f"连接 {kind} {cfg.get('host')}:{cfg.get('port')}")
        cli = connect_database(cfg)
        report["connected"] = True
        try:
            from tool_runtime import check_db_readonly
            ro = check_db_readonly(cli, norm_kind)
            report["readonly"] = ro.get("readonly")
            report["readonly_detail"] = ro.get("detail", "")
            if ro.get("readonly") is False:
                report["warnings"].append(
                    "当前账号具备写权限（非只读），建议改用只读审计账号以符合最小权限")
        except Exception:
            pass
        if do_config:
            report["findings"].extend(check_database_config(cli, norm_kind))
        if do_sensitive:
            sampling = sampling or {}
            res = detect_storage_sensitive(
                cli, norm_kind, patterns, cancel_check=cancel_check,
                progress=progress,
                max_tables=sampling.get("max_tables"),
                max_rows=sampling.get("max_rows"))
            report["findings"].extend(res["findings"])
            report["tables"] = res["tables"]
            report["fields"] = res["fields"]
    except Exception as e:
        try:
            from tool_runtime import classify_connection_error
            report["error"] = classify_connection_error(
                e, cfg.get("host"), cfg.get("port"))
        except Exception:
            report["error"] = str(e)[:300]
    finally:
        if cli is not None:
            try:
                cli.close()
            except Exception:
                pass
    return report

# ============================================================
# 批量与输入适配（P0-3）
# ============================================================
CREDENTIAL_CSV_ALIASES = {
    "label": ("label", "名称", "name"),
    "kind": ("kind", "类型", "type", "db_type"),
    "host": ("host", "主机", "ip", "address"),
    "port": ("port", "端口"),
    "user": ("user", "username", "账号", "用户名"),
    "password": ("password", "pwd", "口令", "密码"),
    "database": ("database", "db", "db_name", "库名"),
}


def credentials_from_csv(path: str) -> List[Dict[str, Any]]:
    """凭据清单导入（P0-3）：兼容中英文表头，返回标准凭据字典列表。"""
    import csv
    rows: List[Dict[str, Any]] = []
    with open(path, encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for raw in reader:
            low = {str(k).strip().lower(): (v or "").strip()
                   for k, v in raw.items()}
            item = {}
            for field, aliases in CREDENTIAL_CSV_ALIASES.items():
                for alias in aliases:
                    if alias in low and low[alias]:
                        item[field] = low[alias]
                        break
                else:
                    item[field] = ""
            if not item.get("host"):
                continue
            kind = (item.get("kind") or "mysql").lower()
            kind = {"postgres": "pg", "postgresql": "pg"}.get(kind, kind)
            if kind not in ("mysql", "pg", "redis"):
                continue
            item["kind"] = kind
            try:
                item["port"] = int(item.get("port") or 0) or {
                    "mysql": 3306, "pg": 5432, "redis": 6379}[kind]
            except (TypeError, ValueError):
                item["port"] = {"mysql": 3306, "pg": 5432, "redis": 6379}[kind]
            item["label"] = item.get("label") or f"{item['host']}:{item['port']}"
            item["use_tls"] = False
            rows.append(item)
    return rows


def verify_credentials(cfgs: List[Dict[str, Any]], max_workers: int = 4,
                       cancel_check=None) -> List[Dict[str, Any]]:
    """凭据试连校验（P0-3）：并发验证连通性与认证，返回每项结果。"""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    results = []

    def _one(cfg):
        if cancel_check and cancel_check():
            return {"label": cfg.get("label"), "ok": False, "error": "已取消"}
        try:
            cli = connect_database(cfg)
        except Exception as e:
            try:
                from tool_runtime import classify_connection_error
                return {"label": cfg.get("label"), "ok": False,
                        "error": classify_connection_error(
                            e, cfg.get("host"), cfg.get("port"))}
            except Exception:
                return {"label": cfg.get("label"), "ok": False, "error": str(e)[:200]}
        try:
            from tool_runtime import check_db_readonly
            ro = check_db_readonly(cli, cfg.get("kind"))
        except Exception:
            ro = {"readonly": None, "detail": ""}
        finally:
            try:
                cli.close()
            except Exception:
                pass
        return {"label": cfg.get("label"), "ok": True, "error": "",
                "readonly": ro.get("readonly"),
                "readonly_detail": ro.get("detail", "")}

    with ThreadPoolExecutor(max_workers=max(1, int(max_workers))) as pool:
        futures = [pool.submit(_one, c) for c in cfgs]
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as e:
                results.append({"label": "", "ok": False, "error": str(e)[:200]})
    return results


def probe_many_databases(cfgs: List[Dict[str, Any]], patterns: List[Dict[str, Any]],
                         do_sensitive: bool = True, do_config: bool = True,
                         max_workers: int = 4, cancel_check=None,
                         progress=None, sampling: Dict[str, Any] = None
                         ) -> List[Dict[str, Any]]:
    """批量数据库核查（P0-3）：并发执行 probe_database，单项失败不影响整体。"""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    def _one(cfg):
        if progress:
            progress(f"核查 {cfg.get('label') or cfg.get('host')}")
        return probe_database(cfg, patterns, do_sensitive=do_sensitive,
                              do_config=do_config, cancel_check=cancel_check,
                              progress=progress, sampling=sampling)

    reports = []
    with ThreadPoolExecutor(max_workers=max(1, int(max_workers))) as pool:
        futures = {pool.submit(_one, c): c for c in cfgs}
        for fut in as_completed(futures):
            cfg = futures[fut]
            try:
                report = fut.result()
            except Exception as e:
                report = {"kind": cfg.get("kind"), "host": cfg.get("host"),
                          "port": cfg.get("port"), "connected": False,
                          "error": str(e)[:300], "findings": [],
                          "tables": 0, "fields": 0}
            report["label"] = cfg.get("label") or cfg.get("host")
            reports.append(report)
    return reports
