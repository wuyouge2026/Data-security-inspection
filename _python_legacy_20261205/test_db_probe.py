# -*- coding: utf-8 -*-
"""第 0 批决策门：自研协议客户端（Redis / PostgreSQL / MySQL）认证可行性验证。

使用协议桩服务端在本地真实验证：
    - Redis RESP AUTH + SCAN/GET
    - PG v3 md5 认证 + SCRAM-SHA-256 认证 + 简单查询
    - MySQL mysql_native_password / caching_sha2_password（fast + RSA 全认证）
全部为客户端的真实握手/加密/解析路径，桩服务端仅实现服务端侧对等逻辑。
"""
import base64
import hashlib
import hmac
import os
import socket
import struct
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from db_probe_engine import MySQLClient, PGClient, RedisClient  # noqa: E402

PASS = 0
FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name} {extra}")


class FakeServer:
    def __init__(self, handler):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.handler = handler
        self.threads = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            t = threading.Thread(target=self._run, args=(conn,), daemon=True)
            t.start()
            self.threads.append(t)

    def _run(self, conn):
        try:
            self.handler(conn)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        c = conn.recv(n - len(buf))
        if not c:
            raise ConnectionError("closed")
        buf += c
    return buf


def read_line(conn):
    buf = b""
    while not buf.endswith(b"\r\n"):
        buf += conn.recv(1)
    return buf[:-2]


# ============================================================
# Redis 桩
# ============================================================
def redis_handler(conn):
    authed = {"ok": False}
    while True:
        line = read_line(conn)
        if not line.startswith(b"*"):
            return
        n = int(line[1:])
        args = []
        for _ in range(n):
            ln = int(read_line(conn)[1:])
            args.append(recv_exact(conn, ln + 2)[:-2])
        cmd = args[0].upper()
        if cmd == b"AUTH":
            pwd = args[-1].decode()
            if pwd == "redispass":
                authed["ok"] = True
                conn.sendall(b"+OK\r\n")
            else:
                conn.sendall(b"-ERR invalid password\r\n")
        elif cmd == b"PING":
            if not authed["ok"]:
                conn.sendall(b"-NOAUTH Authentication required.\r\n")
            else:
                conn.sendall(b"+PONG\r\n")
        elif cmd == b"SCAN":
            if not authed["ok"]:
                conn.sendall(b"-NOAUTH Authentication required.\r\n")
                continue
            keys = [b"user:1:phone"]
            payload = b"*2\r\n$1\r\n0\r\n*1\r\n$12\r\nuser:1:phone\r\n"
            conn.sendall(payload)
        elif cmd == b"TYPE":
            conn.sendall(b"+string\r\n")
        elif cmd == b"GET":
            val = b"13800138000"
            conn.sendall(b"$11\r\n" + val + b"\r\n")
        else:
            conn.sendall(b"+OK\r\n")


def test_redis():
    print("[1] Redis RESP 客户端")
    srv = FakeServer(redis_handler)
    try:
        cli = RedisClient("127.0.0.1", srv.port, "redispass")
        cli.login()
        keys = cli.scan_keys()
        check("AUTH+PING 登录成功", True)
        check("SCAN 返回键", keys == [b"user:1:phone"], str(keys))
        check("GET 读取成功", cli.read_value(b"user:1:phone") == "13800138000")
        cli.close()
        # 错误口令
        bad = RedisClient("127.0.0.1", srv.port, "wrong")
        try:
            bad.login()
            check("错误口令被拒绝", False)
        except Exception:
            check("错误口令被拒绝", True)
        finally:
            bad.close()
    finally:
        srv.close()


# ============================================================
# PostgreSQL 桩（md5 与 SCRAM 两条路径）
# ============================================================
def pg_read_msg(conn):
    head = recv_exact(conn, 5)
    mtype = head[:1]
    length = struct.unpack("!i", head[1:])[0]
    body = recv_exact(conn, length - 4) if length > 4 else b""
    return mtype, body


def pg_send(conn, mtype, payload=b""):
    conn.sendall(mtype + struct.pack("!i", len(payload) + 4) + payload)


def pg_handler_factory(scram=False):
    def handler(conn):
        head = recv_exact(conn, 4)
        length = struct.unpack("!i", head)[0]
        if length == 8:
            recv_exact(conn, 4)  # SSLRequest
            conn.sendall(b"N")
            head = recv_exact(conn, 4)
            length = struct.unpack("!i", head)[0]
        body = recv_exact(conn, length - 4)
        # body: protocol(4) + params
        if not scram:
            salt = b"\x01\x02\x03\x04"
            pg_send(conn, b"R", struct.pack("!i", 5) + salt)
            t, b = pg_read_msg(conn)
            assert t == b"p"
            given = b[:-1].decode()
            inner = hashlib.md5((b"pgpass" + b"tester")).hexdigest().encode()
            expect = "md5" + hashlib.md5(inner + salt).hexdigest()
            if given != expect:
                pg_send(conn, b"E", b"SERROR\x00Mpassword authentication failed\x00\x00")
                return
        else:
            pg_send(conn, b"R", struct.pack("!i", 10) + b"SCRAM-SHA-256\x00\x00")
            t, b = pg_read_msg(conn)
            assert t == b"p"
            mech_end = b.index(b"\x00")
            first = b[mech_end + 1 + 4:]
            client_first = first.decode()
            client_first_bare = client_first[3:]
            attrs = dict(kv.split("=", 1) for kv in client_first_bare.split(","))
            client_nonce = attrs["r"]
            server_nonce = client_nonce + base64.b64encode(os.urandom(9)).decode()
            salt = os.urandom(16)
            iterations = 4096
            server_first = f"r={server_nonce},s={base64.b64encode(salt).decode()},i={iterations}"
            pg_send(conn, b"R", struct.pack("!i", 11) + server_first.encode())
            t, b = pg_read_msg(conn)
            final = b.decode()
            fattrs = dict(kv.split("=", 1) for kv in final.split(","))
            salted = hashlib.pbkdf2_hmac("sha256", b"pgpass", salt, iterations, 32)
            client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
            stored_key = hashlib.sha256(client_key).digest()
            final_bare = final.rsplit(",p=", 1)[0]
            auth_msg = f"{client_first_bare},{server_first},{final_bare}".encode()
            client_sig = hmac.new(stored_key, auth_msg, hashlib.sha256).digest()
            proof = base64.b64decode(fattrs["p"])
            recovered_key = bytes(a ^ b2 for a, b2 in zip(proof, client_sig))
            if hashlib.sha256(recovered_key).digest() != stored_key:
                pg_send(conn, b"E", b"SERROR\x00Mpassword authentication failed\x00\x00")
                return
            server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
            server_sig = hmac.new(server_key, auth_msg, hashlib.sha256).digest()
            pg_send(conn, b"R", struct.pack("!i", 12) + b"v=" + base64.b64encode(server_sig))
        pg_send(conn, b"R", struct.pack("!i", 0))
        pg_send(conn, b"S", b"server_version\x0016.0\x00")
        pg_send(conn, b"K", b"\x00\x00\x00\x01\x00\x00\x00\x02")
        pg_send(conn, b"Z", b"I")
        # 查询循环
        while True:
            t, b = pg_read_msg(conn)
            if t == b"Q":
                sql = b[:-1].decode()
                if "pg_tables" in sql:
                    rows = [("public", "users")]
                elif "pg_roles" in sql:
                    rows = [("pgadmin", "t")]
                else:
                    rows = [("1", "13800138000")]
                for r in rows:
                    payload = struct.pack("!h", len(r))
                    for cell in r:
                        data = cell.encode()
                        payload += struct.pack("!i", len(data)) + data
                    pg_send(conn, b"D", payload)
                pg_send(conn, b"C", b"SELECT 1\x00")
                pg_send(conn, b"Z", b"I")
            elif t == b"X":
                return
    return handler


def test_pg():
    print("[2] PostgreSQL v3 客户端")
    srv = FakeServer(pg_handler_factory(scram=False))
    try:
        cli = PGClient("127.0.0.1", srv.port, "tester", "pgpass", "testdb", use_tls=False)
        cli.login()
        rows = cli.query("SELECT * FROM users")
        check("md5 认证登录成功", True)
        check("简单查询返回行", rows == [["1", "13800138000"]], str(rows))
        cli.close()
    finally:
        srv.close()

    srv = FakeServer(pg_handler_factory(scram=True))
    try:
        cli = PGClient("127.0.0.1", srv.port, "tester", "pgpass", "testdb", use_tls=False)
        cli.login()
        rows = cli.query("SELECT tablename FROM pg_tables")
        check("SCRAM-SHA-256 认证登录成功", True)
        check("SCRAM 会话查询正常", rows == [["public", "users"]], str(rows))
        cli.close()
    finally:
        srv.close()

    srv = FakeServer(pg_handler_factory(scram=True))
    try:
        cli = PGClient("127.0.0.1", srv.port, "tester", "badpass", "testdb", use_tls=False)
        try:
            cli.login()
            check("SCRAM 错误口令被拒绝", False)
        except Exception:
            check("SCRAM 错误口令被拒绝", True)
        finally:
            cli.close()
    finally:
        srv.close()


# ============================================================
# MySQL 桩（native / caching_sha2 fast / caching_sha2 RSA 全认证）
# ============================================================
from Crypto.PublicKey import RSA  # noqa: E402
from Crypto.Cipher import PKCS1_OAEP  # noqa: E402

RSA_KEY = RSA.generate(2048)
RSA_PEM = RSA_KEY.publickey().export_key().decode()


def my_read(conn):
    head = recv_exact(conn, 4)
    length = head[0] | (head[1] << 8) | (head[2] << 16)
    seq = head[3]
    return seq, recv_exact(conn, length)


def my_send(conn, seq, payload):
    conn.sendall(struct.pack("<I", len(payload))[:3] + bytes([seq & 0xFF]) + payload)


def my_handler_factory(plugin="mysql_native_password", require_full_auth=False):
    def handler(conn):
        nonce = os.urandom(20)
        caps = 0x00000001 | 0x00000200 | 0x00008000 | 0x00080000 | 0x00200000
        payload = b"\x0a8.0.36-fake\x00"
        payload += struct.pack("<I", 1)
        payload += nonce[:8] + b"\x00"
        payload += struct.pack("<H", caps & 0xFFFF)
        payload += b"\x21" + struct.pack("<H", 2)
        payload += struct.pack("<H", caps >> 16)
        payload += bytes([21]) + b"\x00" * 10
        payload += nonce[8:] + b"\x00"
        payload += plugin.encode() + b"\x00"
        my_send(conn, 0, payload)

        seq, resp = my_read(conn)
        # 解析客户端认证响应
        pos = 4 + 4 + 1 + 23
        user_end = resp.index(b"\x00", pos)
        user = resp[pos:user_end].decode()
        pos = user_end + 1
        auth_len = resp[pos]
        token = resp[pos + 1:pos + 1 + auth_len]

        def expected_native():
            s1 = hashlib.sha1(b"mysqlpass").digest()
            s2 = hashlib.sha1(s1).digest()
            t = hashlib.sha1(nonce + s2).digest()
            return bytes(a ^ b for a, b in zip(s1, t))

        def expected_sha2():
            s1 = hashlib.sha256(b"mysqlpass").digest()
            s2 = hashlib.sha256(s1).digest()
            t = hashlib.sha256(s2 + nonce).digest()
            return bytes(a ^ b for a, b in zip(s1, t))

        if plugin == "mysql_native_password":
            if user != "root" or token != expected_native():
                my_send(conn, seq + 1, b"\xff" + struct.pack("<H", 1045)
                        + b"#28000Access denied\x00")
                return
        else:
            if require_full_auth:
                my_send(conn, seq + 1, b"\x01\x04")   # full auth required
                s2, req = my_read(conn)
                if req != b"\x02":
                    return
                my_send(conn, s2 + 1, b"\x01" + RSA_PEM.encode())
                s3, cipher = my_read(conn)
                try:
                    plain = PKCS1_OAEP.new(RSA_KEY).decrypt(cipher)
                except Exception:
                    return
                scrambled = plain
                pw = bytes(b ^ nonce[i % len(nonce)] for i, b in enumerate(scrambled))
                if pw != b"mysqlpass\x00":
                    my_send(conn, s3 + 1, b"\xff" + struct.pack("<H", 1045)
                            + b"#28000Access denied\x00")
                    return
            else:
                if token != expected_sha2():
                    my_send(conn, seq + 1, b"\xff" + struct.pack("<H", 1045)
                            + b"#28000Access denied\x00")
                    return
                my_send(conn, seq + 1, b"\x01\x03")   # fast auth success
                seq += 1
        my_send(conn, seq + 1, b"\x00\x00\x00\x02\x00\x00\x00")

        # 查询循环
        while True:
            try:
                seq, pkt = my_read(conn)
            except ConnectionError:
                return
            if pkt[:1] == b"\x03":
                sql = pkt[1:-1].decode()
                if "information_schema.tables" in sql:
                    rows = [["appdb", "users"]]
                elif "mysql.user" in sql:
                    rows = [["app", "%", "Y"]]
                else:
                    rows = [["1", "13800138000"]]
                my_send(conn, 1, bytes([len(rows[0])]))
                for _ in rows[0]:
                    my_send(conn, 2, b"\x03def\x00\x00\x00")
                my_send(conn, 3, b"\xfe\x00\x00\x02\x00")
                seq = 3
                for r in rows:
                    payload = b""
                    for cell in r:
                        data = cell.encode()
                        payload += bytes([len(data)]) + data
                    seq += 1
                    my_send(conn, seq, payload)
                my_send(conn, seq + 1, b"\xfe\x00\x00\x02\x00")
            elif pkt[:1] == b"\x01":
                return
    return handler


def test_mysql():
    print("[3] MySQL 4.1+ 客户端")
    # native
    srv = FakeServer(my_handler_factory("mysql_native_password"))
    try:
        cli = MySQLClient("127.0.0.1", srv.port, "root", "mysqlpass")
        cli.login()
        rows = cli.query("SELECT * FROM appdb.users")
        check("mysql_native_password 登录成功", True)
        check("text 协议查询返回行", rows == [["1", "13800138000"]], str(rows))
        cli.close()
    finally:
        srv.close()

    # caching_sha2 fast
    srv = FakeServer(my_handler_factory("caching_sha2_password", False))
    try:
        cli = MySQLClient("127.0.0.1", srv.port, "app", "mysqlpass")
        cli.login()
        rows = cli.query("SELECT user FROM mysql.user")
        check("caching_sha2 fast auth 登录成功", True)
        check("fast auth 后查询正常", rows == [["app", "%", "Y"]], str(rows))
        cli.close()
    finally:
        srv.close()

    # caching_sha2 full RSA
    srv = FakeServer(my_handler_factory("caching_sha2_password", True))
    try:
        cli = MySQLClient("127.0.0.1", srv.port, "app", "mysqlpass")
        cli.login()
        check("caching_sha2 RSA-OAEP 全认证成功", True)
        cli.close()
    finally:
        srv.close()

    # 全认证错误口令
    srv = FakeServer(my_handler_factory("caching_sha2_password", True))
    try:
        cli = MySQLClient("127.0.0.1", srv.port, "app", "wrongpass")
        try:
            cli.login()
            check("RSA 全认证错误口令被拒绝", False)
        except Exception:
            check("RSA 全认证错误口令被拒绝", True)
        finally:
            cli.close()
    finally:
        srv.close()


def main():
    print("=" * 60)
    print("第 0 批决策门：数据库协议客户端可行性验证")
    print("=" * 60)
    test_redis()
    test_pg()
    test_mysql()
    print("-" * 60)
    print(f"结果: {PASS} 通过 / {FAIL} 失败")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
