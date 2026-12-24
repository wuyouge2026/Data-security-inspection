# -*- coding: utf-8 -*-
"""移植批次验收测试：国标缺口补强功能（第 0~3 批 + 可选）。

覆盖：
    N1 存储侧敏感检测（fake MySQL 全链路） / B 配置现查 / N2 弱口令
    N3 出境分析 / N4 加密 ZIP / F 备份校验 / G 勒索特征 / E 国密识别
    N7 白名单 url·regex 抑制与迁移 / N9 快照对比 / N14 pcap 解析 / A 接口暴露面
"""
import io
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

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


# ============================================================
# N4 加密 ZIP
# ============================================================
def test_zipcrypto():
    print("[1] N4 加密交付包（ZipCrypto）")
    from utils_zipcrypto import create_encrypted_zip, verify_encrypted_zip
    d = tempfile.mkdtemp()
    f1 = os.path.join(d, "报告.docx")
    open(f1, "wb").write(os.urandom(4000))
    f2 = os.path.join(d, "清单.json")
    io.open(f2, "w", encoding="utf-8").write('{"项目":"测试"}')
    z = os.path.join(d, "交付包.zip")
    create_encrypted_zip([f1, (f2, "证据/清单.json")], z, "Pass#2026",
                         arc_prefix="包/")
    check("正确口令可解密并校验 CRC", verify_encrypted_zip(z, "Pass#2026"))
    check("错误口令解密失败", not verify_encrypted_zip(z, "wrong-pass"))
    import zipfile
    with zipfile.ZipFile(z) as zf:
        names = zf.namelist()
        ok = all(i.flag_bits & 0x1 for i in zf.infolist())
    check("条目均设置加密标志", ok)
    check("中文路径保留", any(n.endswith("清单.json") for n in names), str(names))


# ============================================================
# G 勒索特征 / E 国密
# ============================================================
def test_patterns_and_sm2():
    print("[2] G 勒索特征 / E 国密识别")
    from sensitive_scanner import _PatternScanner, load_sensitive_patterns
    pats = load_sensitive_patterns()
    ransom = next((p for p in pats if p["id"] == "SENS-RANSOM-NOTE"), None)
    check("内置勒索特征规则存在", ransom is not None)
    sc = _PatternScanner(ransom)
    sc.feed("Your files have been encrypted! READ ME FOR DECRYPT", 1)
    check("勒索说明文本命中", sc.hits >= 2, str(sc.hits))

    import cert_inspector as ci
    check("SM2 签名算法可识别",
          "SM2" in ci._SIG_ALG_NAMES.get("1.2.156.10197.1.501", ""))
    check("SM2 曲线位长登记",
          ci._EC_CURVE_BITS.get("1.2.156.10197.1.301") == 256)


# ============================================================
# F 备份校验
# ============================================================
def test_backup_verify():
    print("[3] F 备份可用性查验")
    from backup_verify import verify_backup_file
    d = tempfile.mkdtemp()
    # ZIP 有效
    import zipfile
    zp = os.path.join(d, "good.zip")
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("a.txt", "hello")
    r = verify_backup_file(zp)
    check("ZIP 备份校验通过", r["ok"] and r["format"] == "zip")
    check("SHA-256 已计算", len(r["sha256"]) == 64)
    # SQLite 有效
    import sqlite3
    sp = os.path.join(d, "db.sqlite")
    conn = sqlite3.connect(sp)
    conn.execute("CREATE TABLE t (id INTEGER)")
    conn.commit(); conn.close()
    r2 = verify_backup_file(sp)
    check("SQLite 备份校验通过", r2["ok"] and r2["format"] == "sqlite")
    # 损坏 ZIP
    bad = os.path.join(d, "bad.zip")
    with open(bad, "wb") as fh:
        fh.write(b"PK\x03\x04" + os.urandom(100))
    r3 = verify_backup_file(bad)
    check("损坏 ZIP 被识别", not r3["ok"])


# ============================================================
# N3 出境分析
# ============================================================
def test_outbound():
    print("[4] N3 出境分析")
    import outbound_engine as oe
    geo = oe._load_geo()
    check("AWS US 段归属 US", oe.classify_ip("52.1.2.3", geo)["region"] == "US")
    check("私网判为 internal", oe.classify_ip("10.1.1.1", geo)["region"] == "internal")
    d = tempfile.mkdtemp()
    csv_path = os.path.join(d, "conn.csv")
    with io.open(csv_path, "w", encoding="utf-8-sig") as fh:
        fh.write("src_ip,dst_ip,dst_port,proto,bytes,app\n")
        fh.write("10.0.0.5,52.1.2.3,443,TCP,1024,CRM\n")
        fh.write("10.0.0.5,10.0.0.9,3306,TCP,2048,DB\n")
        fh.write("10.0.0.6,8.8.8.8,53,UDP,128,DNS\n")
    rows = oe.load_connections(csv_path)
    check("连接日志读取", len(rows) == 3)
    result = oe.analyze_outbound(rows)
    check("识别出境连接 2 条", len(result["outbound"]) == 2,
          str(len(result["outbound"])))
    check("内网连接不计算出境", result["internal_count"] == 1)
    findings = oe.outbound_to_findings(result)
    check("生成出境 findings", len(findings) == 2)
    check("finding 归口 2-8 条款",
          all(f["item_code"] == "2-8-1-001" for f in findings))


# ============================================================
# N14 pcap 解析
# ============================================================
def _build_pcap(path, payloads):
    """构造 pcap：Ethernet + IPv4 + TCP + payload"""
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, payload in enumerate(payloads):
            eth = b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + b"\x08\x00"
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + 20 + len(payload),
                             0, 0, 64, 6, 0,
                             socket.inet_aton("10.0.0.5"),
                             socket.inet_aton("93.184.216.34"))
            tcp = struct.pack("!HHIIBBHHH", 40000 + i, 80, 1, 1, 0x50, 0x18,
                              1024, 0, 0)
            pkt = eth + ip + tcp + payload
            fh.write(struct.pack("<IIII", int(time.time()) + i, 0,
                                 len(pkt), len(pkt)))
            fh.write(pkt)


def test_pcap():
    print("[5] N14 pcap 离线解析")
    import pcap_engine
    from sensitive_scanner import load_sensitive_patterns
    d = tempfile.mkdtemp()
    p = os.path.join(d, "t.pcap")
    http_req = (b"GET /api/user?phone=13800138000&id=1%20union%20select%201 HTTP/1.1\r\n"
                b"Host: app.example.com\r\n\r\n")
    _build_pcap(p, [http_req, b"\x16\x03\x01\x00\x50" + b"\x00" * 20])
    result = pcap_engine.analyze_pcap(p, patterns=load_sensitive_patterns())
    check("报文解析计数", result["packets"] == 2, str(result["packets"]))
    check("HTTP 请求识别", result["http_requests"] == 1)
    check("TLS 记录识别", result["tls_records"] == 1)
    ids = {f["rule_id"] for f in result["findings"]}
    check("SQL 注入载荷检出", "PCAP-HTTP-SQLI" in ids, str(ids))
    check("明文敏感数据检出",
          any(i.startswith("PCAP-SENS-") for i in ids), str(ids))


# ============================================================
# N1/B/N2 fake MySQL 全链路
# ============================================================
def test_db_probe():
    print("[6] N1/B/N2 数据库核查（fake MySQL）")
    import test_db_probe as fake
    from db_probe_engine import probe_database, test_weak_passwords
    from sensitive_scanner import load_sensitive_patterns

    srv = fake.FakeServer(fake.my_handler_factory("mysql_native_password"))
    try:
        cfg = {"kind": "mysql", "host": "127.0.0.1", "port": srv.port,
               "user": "root", "password": "mysqlpass"}
        # 让桩服务端返回敏感数据：默认 query 返回 13800138000（手机号）
        report = probe_database(cfg, load_sensitive_patterns())
        check("连接成功", report["connected"], report.get("error", ""))
        ids = {f["rule_id"] for f in report["findings"]}
        check("存储侧敏感检测命中", any(i.startswith("DBSTOR-SENS") for i in ids),
              str(ids))
        check("配置现查（远程/超级账号）",
              "DBCFG-MYSQL-ACCOUNTS" in ids, str(ids))
        weak = test_weak_passwords("127.0.0.1", srv.port, "mysql", ["root"])
        check("弱口令字典未误报强口令", len(weak) == 0, str(weak))
    finally:
        srv.close()

    # 错误口令：报告 error 且不抛异常
    srv = fake.FakeServer(fake.my_handler_factory("mysql_native_password"))
    try:
        report = probe_database(
            {"kind": "mysql", "host": "127.0.0.1", "port": srv.port,
             "user": "root", "password": "wrong"}, [])
        check("错误口令被安全处理",
              (not report["connected"]) and report["error"], report.get("error"))
    finally:
        srv.close()


# ============================================================
# N7 白名单 url/regex + N9 快照
# ============================================================
def test_db_features():
    print("[7] N7 白名单扩展 / N9 快照 / 迁移")
    from database import DatabaseManager
    d = tempfile.mkdtemp()
    db = DatabaseManager(db_path=os.path.join(d, "t.db"))
    # 项目
    conn = db._get_connection()
    conn.execute("INSERT INTO projects (name, organization) VALUES ('测试项目', '测试单位')")
    conn.commit()
    pid = conn.execute("SELECT id FROM projects").fetchone()[0]
    db._close_conn(conn)

    # N7：url/regex 类型可写入
    db.add_layerb_whitelist(pid, "url", "https://gw.example.com", "网关")
    db.add_layerb_whitelist(pid, "regex", r"(?i)测试环境", "测试环境")
    rules = db.list_layerb_whitelist(pid)
    types = {r["rule_type"] for r in rules}
    check("url/regex 白名单入库", {"url", "regex"} <= types, str(types))

    from layerb_engine import filter_findings_by_whitelist
    findings = [
        {"target_text": "https://gw.example.com/a", "title": "x"},
        {"target_text": "https://prod.example.com/b", "title": "测试环境入口"},
        {"target_text": "https://prod.example.com/c", "title": "真问题"},
    ]
    kept, suppressed, ids = filter_findings_by_whitelist(findings, rules)
    check("url 前缀抑制生效", suppressed == 2 and len(kept) == 1,
          f"{suppressed}/{len(kept)}")
    check("命中计数规则 ID 返回", len(ids) == 2)

    # N9 快照
    s1 = db.create_assessment_snapshot(pid, "初始", {"risks": 1, "findings": 3})
    s2 = db.create_assessment_snapshot(pid, "复核后", {"risks": 2, "findings": 3})
    snaps = db.list_assessment_snapshots(pid)
    check("快照列表", len(snaps) == 2)
    a = db.get_assessment_snapshot(snaps[1]["id"])
    b = db.get_assessment_snapshot(snaps[0]["id"])
    diffs = db.diff_snapshots(a["payload_obj"], b["payload_obj"])
    check("快照差异 = 1 项", len(diffs) == 1 and diffs[0]["key"] == "risks",
          str(diffs))

    # 凭据表 + 保险箱
    from utils import CredentialVault
    enc = CredentialVault.encrypt_password("S3cret!")
    cid = db.add_db_credential(pid, "业务库", "mysql", "10.0.0.5", 3306,
                               "app", enc, "appdb", False, "", None)
    creds = db.list_db_credentials(pid)
    check("凭据入库且口令加密",
          len(creds) == 1 and creds[0]["password_enc"] != "S3cret!"
          and CredentialVault.decrypt_password(creds[0]["password_enc"]) == "S3cret!")
    db.delete_db_credential(cid, pid)
    check("凭据删除", len(db.list_db_credentials(pid)) == 0)


# ============================================================
# A 接口暴露面
# ============================================================
def test_api_surface():
    print("[8] A 接口暴露面核查")
    import http.server
    import web_probe

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/openapi.json":
                body = json.dumps({
                    "openapi": "3.0.0",
                    "paths": {"/api/users": {"get": {}},
                              "/api/orders": {"post": {}}}
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/users":
                body = b'[{"id":1,"name":"admin"}]'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = b"<html>ok</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/"
        result = web_probe.probe(url, probe_level="standard")
        ids = {f["rule_id"] for f in result["findings"]}
        check("接口文档暴露检出", "WEB-API-DOC-EXPOSED" in ids, str(ids))
        check("未鉴权接口抽样检出", "WEB-API-NOAUTH" in ids, str(ids))
        check("接口清单回填", result["api_surface"]["endpoint_count"] == 2,
              str(result["api_surface"]))
    finally:
        srv.shutdown()


# ============================================================
# N6 复核统计（严重度列）— 数据库层聚合
# ============================================================
def test_review_stats():
    print("[9] N6 复核流增强（严重度过滤数据）")
    from database import DatabaseManager
    d = tempfile.mkdtemp()
    db = DatabaseManager(db_path=os.path.join(d, "t2.db"))
    conn = db._get_connection()
    conn.execute("INSERT INTO projects (name, organization) VALUES ('p', 'o')")
    conn.commit()
    pid = conn.execute("SELECT id FROM projects").fetchone()[0]
    db._close_conn(conn)
    db.save_evidence_finding(None, pid, "db_probe", "存储", "R1", "2-2-1-004",
                             "fail", "critical", "致命问题", "摘要", "", "10.0.0.1")
    db.save_evidence_finding(None, pid, "db_probe", "存储", "R2", "2-2-1-004",
                             "partial", "low", "轻微问题", "摘要", "", "10.0.0.2")
    rows = db.get_evidence_findings(pid)
    sev = {r["severity"] for r in rows}
    check("严重度字段持久化", sev == {"critical", "low"}, str(sev))
    reviewed = db.review_evidence_finding(rows[0]["id"], "confirmed", None)
    check("确认严重发现自动生成风险",
          reviewed.get("status") == "confirmed" and reviewed.get("risk_id"),
          str(reviewed))


def main():
    print("=" * 62)
    print("移植批次验收测试（国标缺口补强）")
    print("=" * 62)
    test_zipcrypto()
    test_patterns_and_sm2()
    test_backup_verify()
    test_outbound()
    test_pcap()
    test_db_probe()
    test_db_features()
    test_api_surface()
    test_review_stats()
    print("-" * 62)
    print(f"结果: {PASS} 通过 / {FAIL} 失败")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
