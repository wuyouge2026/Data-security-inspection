# -*- coding: utf-8 -*-
"""
P2 黄金样例生成：层次 A 配置基线/账号权限/日志核查（A1/A2/A4）+ 证书检测（A3）

产出（dsra-go/testdata/golden/）：
- tc_mysql.cnf / tc_secedit.inf / tc_mysql_accounts.csv / tc_mysql_dump.sql /
  tc_win_accounts.csv / tc_audit_log.csv / tc_ssl.conf
- tc_cert_valid.pem / tc_cert_weak.pem / tc_handshake.txt / tc_x509_text.txt
- techcheck_golden.json —— Python run_check / run_check_tls 真实执行结果（serialize_result 三层结构）

TLS 有效期判定依赖 date.today()：golden 记录生成日，Go 侧以同日作为 now 输入保证对等。
"""
import base64
import json
import os
import sys
from datetime import date

DSRA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
GOLDEN = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "testdata", "golden"))
sys.path.insert(0, DSRA_DIR)

from tech_check_engine import run_check, serialize_result  # noqa: E402
from cert_inspector import run_check_tls  # noqa: E402

random = __import__("random")
random.seed(45577)


# ---------------------------------------------------------------------------
# DER 构造（最小证书，供 cert_inspector 简版解析器识别）
# ---------------------------------------------------------------------------

def tlv(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    n = (len(content).bit_length() + 7) // 8
    return bytes([tag, 0x80 | n]) + len(content).to_bytes(n, "big") + content


def oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        if p < 0x80:
            out.append(p)
        else:
            stack = [p & 0x7F]
            p >>= 7
            while p:
                stack.append((p & 0x7F) | 0x80)
                p >>= 7
            out.extend(reversed(stack))
    return bytes(out)


def utc_time(s: str) -> bytes:
    return tlv(0x17, s.encode("ascii"))


def build_cert_der(cn: str, rsa_bits: int, sig_oid: str, nb: str, na: str) -> bytes:
    modulus = bytes([0xC4]) + bytes([random.randint(0, 255) for _ in range(rsa_bits // 8 - 1)])
    rsa_pub = tlv(0x30, tlv(0x02, modulus) + tlv(0x02, b"\x01\x00\x01"))
    spki = tlv(0x30, tlv(0x30, tlv(0x06, oid("1.2.840.113549.1.1.1")) + tlv(0x05, b"")) +
               tlv(0x03, b"\x00" + rsa_pub))
    sig_alg = tlv(0x30, tlv(0x06, oid(sig_oid)) + tlv(0x05, b""))
    tbs = tlv(0x30,
              tlv(0x02, b"\x01") +
              sig_alg +
              tlv(0x30, b"") +
              tlv(0x30, utc_time(nb) + utc_time(na)) +
              tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, oid("2.5.4.3")) + tlv(0x0C, cn.encode("utf-8"))))) +
              spki)
    return tlv(0x30, tbs + sig_alg + tlv(0x03, b"\x00" + b"\x55" * 64))


def pem_of(der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


# ---------------------------------------------------------------------------
# 取证样本
# ---------------------------------------------------------------------------

MYSQL_CNF = """[client]
port=3306

[mysqld]
validate_password=ON
default_password_lifetime=0
bind-address=0.0.0.0
secure_file_priv=NULL
local_infile=1
require_secure_transport=1
log_bin=OFF
"""

SECEDIT_INF = """[Version]
signature="$CHICAGO$"
Revision=1

[System Access]
MinimumPasswordLength = 12
PasswordComplexity = Enabled
MaximumPasswordAge = 0
MinimumPasswordAge = 1
LockoutBadCount = 3
"""

MYSQL_ACCOUNTS_CSV = """user,host,authentication_string,password,super_priv
root,%,,,Y
app,%,*A1B2C3D4,,N
dev,localhost,*E5F6A7B8,valid,N
,%,,,,N
admin,%,*F9E8D7C6,,Y
"""

MYSQL_DUMP_SQL = """-- MySQL dump
CREATE USER 'app'@'%' IDENTIFIED BY '';
CREATE USER `dev`@`localhost` IDENTIFIED BY 'Abc!12345';
CREATE USER backup@%;
GRANT ALL PRIVILEGES ON *.* TO 'root'@'%';
GRANT SELECT, INSERT ON db1.* TO `dev`@`localhost`;
GRANT SUPER ON *.* TO 'admin'@'10.0.0.1';
"""

WIN_ACCOUNTS_CSV = """name,passwordexpires,enabled,description
user1,,Yes,标准账号
user2,30,Yes,密码30天过期
guest,No,No,来宾
"""

AUDIT_LOG_CSV = """time,user,ip,operation
2025-04-01 08:00:00,admin,192.168.1.10,登录成功
2025-05-15 09:30:00,userA,192.168.1.22,数据导出
2025-07-20 10:00:00,userB,10.0.0.8,登录失败
2025-09-01 11:20:00,admin,192.168.1.10,密码错误
2025-10-18 14:00:00,userC,172.16.0.5,批量下载
"""

SSL_CONF = """[ssl]
ssl_protocols = TLSv1 TLSv1.2
ssl_ciphers = RC4-SHA:AES128-GCM-SHA256
ssl-prefer-server-ciphers = on
"""

HANDSHAKE_TXT = """depth=0 CN = test-server
verify error: self signed certificate
New, TLSv1.0, Cipher is RC4-SHA
Server public key is 2048 bit
Protocol : TLSv1.2
Cipher    : ECDHE-RSA-AES256-GCM-SHA384
"""

X509_TEXT = """Certificate:
    Signature Algorithm: md5WithRSAEncryption
        Not Before: Jan  1 00:00:00 2020 GMT
        Not After : Jan  1 00:00:00 2020 GMT
    Public Key Algorithm: rsaEncryption
        Public-Key: (1024 bit)
"""


def main():
    os.makedirs(GOLDEN, exist_ok=True)
    files = {
        "tc_mysql.cnf": MYSQL_CNF,
        "tc_secedit.inf": SECEDIT_INF,
        "tc_mysql_accounts.csv": MYSQL_ACCOUNTS_CSV,
        "tc_mysql_dump.sql": MYSQL_DUMP_SQL,
        "tc_win_accounts.csv": WIN_ACCOUNTS_CSV,
        "tc_audit_log.csv": AUDIT_LOG_CSV,
        "tc_ssl.conf": SSL_CONF,
        "tc_cert_valid.pem": pem_of(build_cert_der(
            "test-valid", 2048, "1.2.840.113549.1.1.11", "250101000000Z", "350101000000Z")),
        "tc_cert_weak.pem": pem_of(build_cert_der(
            "test-weak", 1024, "1.2.840.113549.1.1.4", "190101000000Z", "200101000000Z")),
        "tc_handshake.txt": HANDSHAKE_TXT,
        "tc_x509_text.txt": X509_TEXT,
    }
    kinds = {
        "tc_mysql.cnf": "run_check",
        "tc_secedit.inf": "run_check",
        "tc_mysql_accounts.csv": "run_check",
        "tc_mysql_dump.sql": "run_check",
        "tc_win_accounts.csv": "run_check",
        "tc_audit_log.csv": "run_check",
        "tc_ssl.conf": "run_check",
        "tc_cert_valid.pem": "run_check_tls",
        "tc_cert_weak.pem": "run_check_tls",
        "tc_handshake.txt": "run_check_tls",
        "tc_x509_text.txt": "run_check_tls",
    }
    entries = []
    for name, content in files.items():
        path = os.path.join(GOLDEN, name)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(content)
        if kinds[name] == "run_check":
            res = run_check(path)
        else:
            res = run_check_tls(path)
        entries.append({
            "file": name,
            "kind": kinds[name],
            "result": serialize_result(res),
        })

    golden = {
        "generated_on": date.today().isoformat(),  # TLS 有效期判定基准日
        "entries": entries,
    }
    out = os.path.join(GOLDEN, "techcheck_golden.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(golden, f, ensure_ascii=False, indent=1)

    for e in entries:
        s = e["result"]["summary"]
        print(f"  {e['file']} [{e['result']['check_type']}] total={s['total']} "
              f"pass={s['pass']} partial={s['partial']} fail={s['fail']} "
              f"nf={s['not_found']} err={s['error']}")
    print("golden:", out)


if __name__ == "__main__":
    main()
