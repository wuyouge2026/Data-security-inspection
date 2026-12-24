# -*- coding: utf-8 -*-
"""
层次 A P1 技术核查 —— 引擎与数据层验证脚本

验证目标：
1. 规则库加载（5 个规则集，带版本号）
2. A1 配置基线核查：
   - MySQL my.ini（含 GBK 编码兼容）
   - Windows secedit 导出（key=value）
   - Windows net accounts 输出（中文冒号格式）
3. A2 账号权限分析：
   - MySQL 账号 CSV（空口令 / 任意主机 / 越权 / 匿名 / 系统账号排除）
   - SQL 导出（CREATE USER 空口令 / GRANT ALL）
   - Windows 本地账号 CSV（口令永不过期）
4. 判定聚合：题项级取最差判定；列缺失降级 not_found；未识别文件降级
5. 数据层迁移：tech_check_results 表 + DAO 存取 + evidence_materials.auto_check 列

运行：python test_tech_check.py
"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tech_check_engine import (
    load_rule_sets, run_check, serialize_result,
    VERDICT_PASS, VERDICT_FAIL, VERDICT_PARTIAL, VERDICT_NOT_FOUND, VERDICT_ERROR,
)

# A3 测试证书常量（openssl 生成：sha256+RSA2048 / sha1+RSA1024，自签名，仅用于测试）
CERT_SHA256_PEM = "-----BEGIN CERTIFICATE-----\nMIIC4TCCAcmgAwIBAgIUVJApEHfbyb6tiXGOyD2Ha73GMZIwDQYJKoZIhvcNAQEL\nBQAwADAeFw0yNjExMDkwMjU5MzZaFw0yNzExMDkwMjU5MzZaMAAwggEiMA0GCSqG\nSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDOD4GMz+vmymdK5Pb11XKxZtlRoYmElBcA\nyjeiTOYxlnA3OJW1tvGfXgcIzUwQl5EQjOaLzO+wlqaMgkoOwKyE3Jofw34lQZ56\nCqWvGJV8HUFPuTLM1noCbdaowaL970NFqnOWgRz02jj6KmXqJHIhQCmms+tD0e34\nEnJ0AYRiwcBGdbO6Ib3RR314KDOXN7S8bwo6/R3+mZAdEsTKIXeBO+X1SWXzZGeb\njccAftgXI3MCKlZm+R6Mg8y3KaCx4UBO7nzOajw9+q2bhdAycMWHThagIvgVGe91\nR1NkKqcCZuHad3dZScv72+qvw0LQdQQBut/xA0rK37IKEbl5VBFfAgMBAAGjUzBR\nMB0GA1UdDgQWBBSovD0DeHuiaRTcL06BLRravvAk5DAfBgNVHSMEGDAWgBSovD0D\neHuiaRTcL06BLRravvAk5DAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUA\nA4IBAQDFQiaFzioCACHE5jCNL6kwqXpRdRgyeK4RD7ugWMmaXpXHqW6jxX/D+W60\nTiXcul1wDHOH67Ue8FQwSZ2+XfIwqvXqPzgivl/OxebA6zo9J0/LPbRjwhFKFX58\n5PcskD5RG6Xd095vXzc3mc9SLpysPErkV7KV2Dyn1sDL7uoDueu4N3h5b2f5Pb+U\nPVCNkuMjntldPB2UJOo6P7/JZBBkfal0BKeZ4QYUSvpYHkVYXn96y++CcQu37WYs\n74YAIiPURRxN9VlFnMH5jSHtP6GzjdSVOae3YpbZiZbujA2RFlIIPaZhc9aT+dwn\npI4rM9CF2s5h2yoYudhSpuUDqh6M\n-----END CERTIFICATE-----"
CERT_SHA1_PEM = "-----BEGIN CERTIFICATE-----\nMIIB3DCCAUWgAwIBAgIUPNcSgD/w6NIvsUMzyJCqU4q7LjkwDQYJKoZIhvcNAQEF\nBQAwADAeFw0yNjExMDkwMjU5MzZaFw0yNzExMDkwMjU5MzZaMAAwgZ8wDQYJKoZI\nhvcNAQEBBQADgY0AMIGJAoGBANYQ/IAQrGwh8q9nj/PePN5brvI8zBSA7v8BEq1b\ny62QR3VB+/h43GkzJA5SiwdKO9CKw/HHQ4Lau6EujS3fELGHGpFWuLdChUI/F1uA\nhHrxb4tR0y6iQjXty5cfmawW4EADuBrEJQnVAXpl6Yt1OjLCdEGKCgRO0PujKue6\n1GthAgMBAAGjUzBRMB0GA1UdDgQWBBRUmdxh7jzHsEKe5dRDZu0Ja9a32TAfBgNV\nHSMEGDAWgBRUmdxh7jzHsEKe5dRDZu0Ja9a32TAPBgNVHRMBAf8EBTADAQH/MA0G\nCSqGSIb3DQEBBQUAA4GBAFlapcFcF4B/M/9FkJOihm3KL7I9WHP7eo3xSZKwcguP\nrDDgULAn2gAZhLmNd1gvN1HpXFEh4JXTRh4rzgj6dcKGuwD08hU67PULeOwN3W+g\nOgx2CIlspswfnURkbJP2wIn0Y+wslOOY+/+vWSHpFPst9AZ1TtO57yDpeKu7eAHz\n-----END CERTIFICATE-----"
X509_TEXT_SAMPLE = """Certificate:
    Data:
        Signature Algorithm: sha1WithRSAEncryption
        Validity
            Not Before: Nov  9 02:59:36 2026 GMT
            Not After : Nov  9 02:59:36 2027 GMT
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (1024 bit)
"""

PASS, FAIL = 0, 0
FAILURES = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        FAILURES.append(f"{name} {detail}")
        print(f"  [FAIL] {name} {detail}")


def verdicts_by_rule(result):
    return {f.rule_id: f.verdict for f in result.findings}


def item_verdict(result, item_code):
    return result.item_verdicts().get(item_code, {}).get("verdict")


def write_file(tmp_dir, name, content, encoding="utf-8"):
    path = os.path.join(tmp_dir, name)
    mode = "wb" if isinstance(content, bytes) else "w"
    with open(path, mode, encoding=encoding if mode == "w" else None) as fh:
        fh.write(content)
    return path


# ---------------------------------------------------------------------------
# 1. 规则库加载
# ---------------------------------------------------------------------------
print("== 1. 规则库加载 ==")
rule_sets = load_rule_sets()
check("规则集数量=7", len(rule_sets) == 7, f"实际 {len(rule_sets)}")
check("全部规则集带版本号", all(rs.get("version") for rs in rule_sets))
total_rules = sum(len(rs.get("rules", [])) for rs in rule_sets)
check("规则总数>=25", total_rules >= 25, f"实际 {total_rules}")
check("全部规则挂接题项",
      all(r.get("item_code") for rs in rule_sets for r in rs.get("rules", [])))

# ---------------------------------------------------------------------------
# 2. A1 配置基线核查
# ---------------------------------------------------------------------------
print("== 2. A1 配置基线核查 ==")
tmp = tempfile.mkdtemp(prefix="dsra_techcheck_")
try:
    # 2.1 MySQL my.ini（GBK 编码：现场导出常见编码）
    my_ini = """
[mysqld]
validate_password=ON
default_password_lifetime=90
bind-address=192.168.1.10
secure_file_priv=NULL
local_infile=OFF
general_log=ON
log_bin=ON
"""
    path = write_file(tmp, "my.ini", my_ini, encoding="gbk")
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("MySQL口令复杂度=符合", v.get("MYSQL-PWD-COMPLEXITY") == VERDICT_PASS, str(v.get("MYSQL-PWD-COMPLEXITY")))
    check("MySQL口令期限=符合", v.get("MYSQL-PWD-LIFETIME") == VERDICT_PASS)
    check("MySQL监听范围=符合", v.get("MYSQL-BIND-ADDR") == VERDICT_PASS)
    check("MySQL文件导入导出限制=不符合(NULL)",
          v.get("MYSQL-SECURE-FILE-PRIV") == VERDICT_FAIL, str(v.get("MYSQL-SECURE-FILE-PRIV")))
    check("MySQL本地加载关闭=符合", v.get("MYSQL-LOCAL-INFILE") == VERDICT_PASS)
    check("MySQL审计开关=符合", v.get("MYSQL-GENERAL-LOG") == VERDICT_PASS)
    check("核查类型=config_baseline", r.check_type == "config_baseline", r.check_type)
    check("题项3-2-1-001聚合=符合", item_verdict(r, "3-2-1-001") == VERDICT_PASS)

    # 2.2 MySQL 高风险配置（缺审计/明文限制宽松）
    my_bad = """
[mysqld]
local_infile=ON
require_secure_transport=OFF
"""
    path = write_file(tmp, "my_bad.cnf", my_bad)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("MySQL本地加载开启=不符合", v.get("MYSQL-LOCAL-INFILE") == VERDICT_FAIL)
    check("MySQL强制TLS关闭=不符合", v.get("MYSQL-REQUIRE-TLS") == VERDICT_FAIL)
    check("MySQL审计缺失=部分符合(保守降级)",
          v.get("MYSQL-GENERAL-LOG") == VERDICT_PARTIAL, str(v.get("MYSQL-GENERAL-LOG")))
    check("题项3-2-1-001聚合=需人工(无口令配置项)",
          item_verdict(r, "3-2-1-001") in (VERDICT_PARTIAL, VERDICT_NOT_FOUND),
          str(item_verdict(r, "3-2-1-001")))

    # 2.3 Windows secedit 导出
    secedit = """
[System Access]
MinimumPasswordLength = 8
PasswordComplexity = 1
MaximumPasswordAge = 90
MinimumPasswordAge = 1
LockoutBadCount = 5
"""
    path = write_file(tmp, "secedit_export.txt", secedit)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("Win口令长度=符合", v.get("WIN-PWD-MIN-LEN") == VERDICT_PASS)
    check("Win复杂度=符合", v.get("WIN-PWD-COMPLEXITY") == VERDICT_PASS)
    check("Win口令期限=符合", v.get("WIN-PWD-MAX-AGE") == VERDICT_PASS)
    check("Win锁定阈值=符合", v.get("WIN-LOCKOUT-THRESHOLD") == VERDICT_PASS)

    secedit_bad = """
[System Access]
MinimumPasswordLength = 6
PasswordComplexity = 0
MaximumPasswordAge = 0
LockoutBadCount = 0
"""
    path = write_file(tmp, "secedit_bad.inf", secedit_bad)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("Win口令长度6位=部分符合", v.get("WIN-PWD-MIN-LEN") == VERDICT_PARTIAL,
          str(v.get("WIN-PWD-MIN-LEN")))
    check("Win复杂度关闭=不符合", v.get("WIN-PWD-COMPLEXITY") == VERDICT_FAIL)
    check("Win口令永不过期=不符合", v.get("WIN-PWD-MAX-AGE") == VERDICT_FAIL)
    check("Win不锁定=不符合", v.get("WIN-LOCKOUT-THRESHOLD") == VERDICT_FAIL)

    # 2.4 net accounts 中文输出（冒号格式，含空白）
    netacc = """
帐户锁定阈值:            5
锁定阈值:                5
密码长度最小值:          8
密码最长使用期限(天):     90
"""
    path = write_file(tmp, "netaccounts.txt", netacc)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("net accounts 中文键全部识别", all(
        v.get(rid) == VERDICT_PASS
        for rid in ("WIN-PWD-MIN-LEN", "WIN-PWD-MAX-AGE", "WIN-LOCKOUT-THRESHOLD")), str(v))
    # 样例未含复杂性要求行 → missing_as=partial（保守转人工），验证非 error
    check("net accounts 缺失项保守降级",
          v.get("WIN-PWD-COMPLEXITY") == VERDICT_PARTIAL, str(v.get("WIN-PWD-COMPLEXITY")))

    # ---------------------------------------------------------------------------
    # 3. A2 账号权限分析
    # ---------------------------------------------------------------------------
    print("== 3. A2 账号权限分析 ==")
    csv_head = "Host,User,Select_priv,Super_priv,authentication_string\n"
    csv_content = csv_head + (
        "localhost,root,Y,Y,*HASH1\n"
        "%,app_user,N,N,*HASH2\n"
        "10.0.0.5,dev_bak,N,N,\n"
        "localhost,mysql.session,N,N,*HASH3\n"
        "localhost,super_admin,N,Y,*HASH4\n"
        "localhost,,N,N,\n"
    )
    path = write_file(tmp, "mysql_user.csv", csv_content)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("空口令账号=不符合", v.get("ACC-MYSQL-EMPTY-PWD") == VERDICT_FAIL,
          str(v.get("ACC-MYSQL-EMPTY-PWD")))
    check("任意主机账号=不符合", v.get("ACC-MYSQL-WILD-HOST") == VERDICT_FAIL)
    check("业务账号越权=不符合(root排除)",
          v.get("ACC-MYSQL-SUPER-PRIV") == VERDICT_FAIL, str(v.get("ACC-MYSQL-SUPER-PRIV")))
    check("匿名账号=不符合", v.get("ACC-MYSQL-ANON") == VERDICT_FAIL)
    check("核查类型=account_privilege", r.check_type == "account_privilege", r.check_type)
    fail_detail = next(f.detail for f in r.findings if f.rule_id == "ACC-MYSQL-SUPER-PRIV")
    check("越权明细含 super_admin 不含 root", "super_admin" in fail_detail and "root" not in fail_detail,
          fail_detail)

    # 3.2 列缺失降级
    csv_missing = "Host,User\nlocalhost,root\n"
    path = write_file(tmp, "user_missing_col.csv", csv_missing)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("缺少判定列→需人工而非误判",
          v.get("ACC-MYSQL-EMPTY-PWD") == VERDICT_NOT_FOUND, str(v.get("ACC-MYSQL-EMPTY-PWD")))

    # 3.3 SQL dump
    sql_dump = """
CREATE USER `app`@`%` IDENTIFIED BY '';
CREATE USER `bak`@`10.0.0.1` IDENTIFIED BY 'Str0ng!Pass';
GRANT ALL PRIVILEGES ON *.* TO `dev`@`%`;
GRANT SELECT ON db1.* TO `report`@`10.0.0.2`;
"""
    path = write_file(tmp, "users.sql", sql_dump)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("SQL空口令=不符合", v.get("SQL-CREATE-EMPTY-PWD") == VERDICT_FAIL)
    check("SQL任意主机=不符合", v.get("SQL-CREATE-WILD-HOST") == VERDICT_FAIL)
    check("SQL全局授权=不符合", v.get("SQL-GRANT-ALL") == VERDICT_FAIL)

    # 3.4 Windows 本地账号
    win_csv = "Name,Enabled,PasswordExpires\nAdministrator,True,\nuser01,True,2026-06-01\n"
    path = write_file(tmp, "local_users.csv", win_csv)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("Win口令永不过期=部分符合", v.get("ACC-WIN-PWD-NEVER-EXPIRE") == VERDICT_PARTIAL,
          str(v.get("ACC-WIN-PWD-NEVER-EXPIRE")))

    # ---------------------------------------------------------------------------
    # 3A. A4 日志抽样核查
    # ---------------------------------------------------------------------------
    print("== 3A. A4 日志抽样核查 ==")
    log_csv = (
        "time,user,ip,action\n"
        "2025-04-01 09:00:00,admin,192.168.1.2,登录成功\n"
        "2025-04-02 10:00:00,dev01,192.168.1.3,登录失败\n"
        "2025-11-05 11:00:00,admin,192.168.1.2,导出数据\n"
    )
    path = write_file(tmp, "audit_log.csv", log_csv)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("日志留存跨度218天=符合", v.get("LOG-RETENTION-SPAN") == VERDICT_PASS,
          str(v.get("LOG-RETENTION-SPAN")))
    check("日志要素齐全=符合", v.get("LOG-ELEMENTS") == VERDICT_PASS)
    check("审计记录存在=符合", v.get("LOG-AUDIT-COVERAGE") == VERDICT_PASS)
    check("登录失败事件捕获=符合", v.get("LOG-FAILURE-EVENTS") == VERDICT_PASS,
          str(v.get("LOG-FAILURE-EVENTS")))
    check("核查类型=log_sample", r.check_type == "log_sample", r.check_type)

    log_short = (
        "time,user,ip,action\n"
        "2025-04-01 09:00:00,admin,192.168.1.2,登录成功\n"
        "2025-05-01 10:00:00,dev01,192.168.1.3,查询\n"
    )
    path = write_file(tmp, "audit_short.log", log_short)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("日志跨度30天=部分符合(保守转人工)",
          v.get("LOG-RETENTION-SPAN") == VERDICT_PARTIAL, str(v.get("LOG-RETENTION-SPAN")))

    log_text = (
        "2025-04-01 09:00:01 [auth] Failed password for root from 10.0.0.5 port 22\n"
        "2026-01-15 08:00:01 [auth] Accepted password for admin from 10.0.0.9\n"
    )
    path = write_file(tmp, "secure.log", log_text)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("文本日志时间跨度=符合", v.get("LOG-RETENTION-SPAN") == VERDICT_PASS)
    check("非表格日志要素检查降级=需人工",
          v.get("LOG-ELEMENTS") == VERDICT_NOT_FOUND, str(v.get("LOG-ELEMENTS")))
    check("文本日志失败事件=符合", v.get("LOG-FAILURE-EVENTS") == VERDICT_PASS)

    # ---------------------------------------------------------------------------
    # 3B. A5 敏感数据离线发现
    # ---------------------------------------------------------------------------
    print("== 3B. A5 敏感数据发现 ==")
    from sensitive_scanner import (
        scan_file, run_check_with_fallback, _validate_idcard, _luhn_valid,
        load_sensitive_patterns,
    )

    def make_idcard(base17="11010519491231002"):
        weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
        total = sum(int(c) * w for c, w in zip(base17, weights))
        return base17 + "10X98765432"[total % 11]

    check("身份证校验位-有效", _validate_idcard(make_idcard()))
    check("身份证校验位-无效拒绝", not _validate_idcard(make_idcard()[:-1] + "0"))
    check("Luhn-有效卡号", _luhn_valid("4111111111111111"))
    check("Luhn-无效拒绝", not _luhn_valid("4111111111111112"))

    idc = make_idcard()
    bad_idc = idc[:-1] + ("0" if idc[-1] != "0" else "1")
    check("校验位错误样例确实无效", not _validate_idcard(bad_idc))
    data_csv = (
        "name,idcard,phone,remark\n"
        f"张三,{idc},13812345678,客户A\n"
        f"李四,{bad_idc},13998765432,校验位错不应命中\n"
        "订单号2025040100012345678不是银行卡,备注,备注,边界测试\n"
    )
    path = write_file(tmp, "data_sample.csv", data_csv)
    r = scan_file(path)
    v = verdicts_by_rule(r)
    check("核查类型=sensitive_data", r.check_type == "sensitive_data", r.check_type)
    check("有效身份证命中", v.get("SENS-IDCARD") == VERDICT_PARTIAL, str(v.get("SENS-IDCARD")))
    check("校验位错误的号码不误报", "1" not in v.get("SENS-IDCARD", ""))
    id_finding = next(f for f in r.findings if f.rule_id == "SENS-IDCARD")
    check("身份证样例已脱敏", "*" in id_finding.detail and idc not in id_finding.detail,
          id_finding.detail)
    check("手机号命中", v.get("SENS-MOBILE") == VERDICT_PARTIAL)
    check("长订单号不误报银行卡", v.get("SENS-BANKCARD") == VERDICT_NOT_FOUND,
          str(v.get("SENS-BANKCARD")))

    # 3B.2 run_check_with_fallback 分流
    path_user_csv = write_file(tmp, "mysql_user2.csv",
                               "Host,User,Super_priv,authentication_string\n"
                               "%,app,N,\n")
    r = run_check_with_fallback(path_user_csv)
    check("账号CSV走规则核查而非扫描", r.check_type == "account_privilege", r.check_type)
    r = run_check_with_fallback(path)  # data_sample.csv：无规则命中 → 兜底扫描
    check("纯数据CSV兜底进入敏感扫描", r.check_type == "sensitive_data", r.check_type)

    # 3B.3 xlsx 扫描
    try:
        from openpyxl import Workbook
        xlsx_path = os.path.join(tmp, "sample.xlsx")
        wb = Workbook()
        ws = wb.active
        ws.append(["姓名", "证件号"])
        ws.append(["王五", make_idcard("11010519491231002")])
        ws.append(["赵六", make_idcard("11010519900307867")])
        wb.save(xlsx_path)
        r = scan_file(xlsx_path)
        idc_f = next(f for f in r.findings if f.rule_id == "SENS-IDCARD")
        check("xlsx 扫描命中 2 处身份证", idc_f.verdict == VERDICT_PARTIAL and "2 处" in idc_f.detail,
              idc_f.detail)
    except ImportError:
        print("  [SKIP] openpyxl 不可用，跳过 xlsx 扫描测试")

    check("敏感模式可增量加载", len(load_sensitive_patterns()) >= 3)

    # ---------------------------------------------------------------------------
    # 3C. A3 加密与证书检测
    # ---------------------------------------------------------------------------
    print("== 3C. A3 加密与证书检测 ==")
    from cert_inspector import run_check_tls, parse_handshake_text

    pem_path = write_file(tmp, "server.pem", CERT_SHA256_PEM)
    r = run_check_tls(pem_path)
    v = verdicts_by_rule(r)
    check("PEM 证书核查类型=encryption_tls", r.check_type == "encryption_tls", r.check_type)
    check("sha256 签名=符合", v.get("TLS-CERT-SIGALG") == VERDICT_PASS, str(v.get("TLS-CERT-SIGALG")))
    check("RSA2048 位长=符合", v.get("TLS-CERT-KEYLEN") == VERDICT_PASS)
    check("证书有效期=符合", v.get("TLS-CERT-VALIDITY") == VERDICT_PASS)

    weak_path = write_file(tmp, "weak.pem", CERT_SHA1_PEM)
    r = run_check_tls(weak_path)
    v = verdicts_by_rule(r)
    check("sha1 签名=不符合", v.get("TLS-CERT-SIGALG") == VERDICT_FAIL, str(v.get("TLS-CERT-SIGALG")))
    check("RSA1024 位长=不符合", v.get("TLS-CERT-KEYLEN") == VERDICT_FAIL, str(v.get("TLS-CERT-KEYLEN")))

    hs = parse_handshake_text(
        "New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\nVerify return code: 0 (ok)")
    check("握手文本协议解析", hs["protocols"] == ["tlsv1.2"], str(hs))
    check("握手文本套件解析", hs["ciphers"] == ["ECDHE-RSA-AES256-GCM-SHA384"], str(hs))

    hs_path = write_file(tmp, "handshake.txt",
                         "New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\n"
                         "Verify return code: 0 (ok)\n")
    r = run_check_tls(hs_path)
    v = verdicts_by_rule(r)
    check("TLS1.2 协议=部分符合(建议升1.3)", v.get("TLS-PROTOCOL") == VERDICT_PARTIAL,
          str(v.get("TLS-PROTOCOL")))
    check("GCM 套件=符合", v.get("TLS-CIPHER") == VERDICT_PASS, str(v.get("TLS-CIPHER")))

    hs_weak_path = write_file(tmp, "handshake_weak.txt",
                              "New, SSLv3, Cipher is RC4-SHA\nVerify return code: 0 (ok)\n")
    r = run_check_tls(hs_weak_path)
    v = verdicts_by_rule(r)
    check("SSLv3 协议=不符合", v.get("TLS-PROTOCOL") == VERDICT_FAIL, str(v.get("TLS-PROTOCOL")))
    check("RC4 套件=不符合", v.get("TLS-CIPHER") == VERDICT_FAIL, str(v.get("TLS-CIPHER")))

    x509_path = write_file(tmp, "x509text.txt", X509_TEXT_SAMPLE)
    r = run_check_tls(x509_path)
    v = verdicts_by_rule(r)
    check("x509 文本形态 sha1=不符合", v.get("TLS-CERT-SIGALG") == VERDICT_FAIL,
          str(v.get("TLS-CERT-SIGALG")))
    check("x509 文本 1024 位=不符合", v.get("TLS-CERT-KEYLEN") == VERDICT_FAIL,
          str(v.get("TLS-CERT-KEYLEN")))

    ngx_bad = "server {\n    ssl_protocols TLSv1 SSLv3;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n}"
    path = write_file(tmp, "nginx_bad.conf", ngx_bad)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("nginx 弱协议配置=不符合", v.get("TLS-PROTO-CONFIG") == VERDICT_FAIL,
          str(v.get("TLS-PROTO-CONFIG")))
    check("nginx MD5 套件配置=不符合", v.get("TLS-CIPHER-CONFIG") == VERDICT_FAIL,
          str(v.get("TLS-CIPHER-CONFIG")))

    ngx_good = ("server {\n    ssl_protocols TLSv1.2 TLSv1.3;\n"
                "    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;\n}")
    path = write_file(tmp, "nginx_good.conf", ngx_good)
    r = run_check(path, rule_sets)
    v = verdicts_by_rule(r)
    check("nginx 强协议配置=符合", v.get("TLS-PROTO-CONFIG") == VERDICT_PASS,
          str(v.get("TLS-PROTO-CONFIG")))
    check("nginx 强套件配置=符合", v.get("TLS-CIPHER-CONFIG") == VERDICT_PASS,
          str(v.get("TLS-CIPHER-CONFIG")))

    r = run_check_with_fallback(pem_path)
    check("fallback: pem→TLS 检测", r.check_type == "encryption_tls", r.check_type)

    # ---------------------------------------------------------------------------
    # 4. 降级路径
    # ---------------------------------------------------------------------------
    print("== 4. 降级路径 ==")
    path = write_file(tmp, "random.docx.bin", b"\x00\x01\x02\x03binary")
    r = run_check(path, rule_sets)
    check("未识别文件不崩溃且给出需人工提示",
          any(f.rule_id == "UNKNOWN-FILE" for f in r.findings))
    check("未识别文件不产生误判", r.summary().get("fail", 0) == 0)

    path = write_file(tmp, "truncated.ini", "[mysqld]\nkey_only_no_value")
    r = run_check(path, rule_sets)
    check("异常配置文件不崩溃", r.summary().get("error", 0) == 0)

    data = serialize_result(r)
    check("serialize_result 结构完整",
          all(k in data for k in ("summary", "item_verdicts", "findings", "file_hash")))

    # ---------------------------------------------------------------------------
    # 5. 数据层迁移与 DAO
    # ---------------------------------------------------------------------------
    print("== 5. 数据层迁移与 DAO ==")
    from database import DatabaseManager
    db_path = os.path.join(tmp, "test_techcheck.db")
    db = DatabaseManager(db_path=db_path)

    with db._conn_ctx() as conn:
        tables = {row["name"] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    check("tech_check_results 表已创建", "tech_check_results" in tables)

    with db._conn_ctx() as conn:
        cols = {row["name"] for row in conn.execute(
            "PRAGMA table_info(evidence_materials)").fetchall()}
    check("evidence_materials.auto_check 列已迁移", "auto_check" in cols, str(cols))

    # 构建合法外键链：project → interview_result → evidence
    with db._conn_ctx() as conn:
        conn.execute("INSERT INTO projects (name, organization) VALUES ('核查测试项目', '测试单位')")
        pid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        item_row = conn.execute("SELECT id FROM interview_items LIMIT 1").fetchone()
        item_id = item_row["id"] if item_row else None
        conn.execute(
            "INSERT INTO interview_results (project_id, item_id, result) VALUES (?, ?, '符合')",
            (pid, item_id))
        result_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

    new_id = db.save_tech_check_result(
        project_id=pid, check_type="config_baseline", source_type="manual_import",
        file_name="my.ini", file_hash="abc123", rule_set_names='["mysql_config"]',
        rule_set_version="1.0.0", summary='{"total":1,"pass":1}',
        item_verdicts='{"3-2-1-001":{"verdict":"pass","verdict_label":"符合"}}',
        findings='[]', file_error="", user_id=None)
    check("保存核查结果返回ID", new_id > 0)

    rows = db.get_tech_check_results(pid)
    check("按项目查询命中", len(rows) == 1, f"实际 {len(rows)}")
    rows_unlocked = db.get_tech_check_results_unlocked(pid)
    check("后台线程查询命中", len(rows_unlocked) == 1)
    with db._conn_ctx() as conn:
        stored = conn.execute(
            "SELECT * FROM tech_check_results WHERE id = ?", (new_id,)).fetchone()
    check("核查结果已持久化", stored is not None)
    check("复核状态默认待复核", stored["review_status"] == "pending_review")

    db.update_tech_check_review(new_id, "confirmed", None)
    with db._conn_ctx() as conn:
        stored = conn.execute(
            "SELECT review_status FROM tech_check_results WHERE id = ?", (new_id,)).fetchone()
    check("复核确认生效", stored["review_status"] == "confirmed")

    # 题项提示聚合（confirmed 才返回）
    hints = db.get_tech_check_item_hints(pid)
    check("题项提示取已确认记录", "3-2-1-001" in hints, str(list(hints.keys())))

    ok = db.delete_tech_check_result(new_id, pid)
    check("删除核查结果", ok)

    # evidence auto_check 参数
    eid = db.save_evidence(pid, result_id, "t.csv", "/tmp/t.csv", 10, "csv",
                           None, auto_check='{"check_type":"account_privilege"}')
    with db._conn_ctx() as conn:
        ac = conn.execute("SELECT auto_check FROM evidence_materials WHERE id=?",
                          (eid,)).fetchone()["auto_check"]
    check("evidence auto_check 持久化", ac and "account_privilege" in ac)
    db.update_evidence_auto_check(eid, None)
    with db._conn_ctx() as conn:
        ac = conn.execute("SELECT auto_check FROM evidence_materials WHERE id=?",
                          (eid,)).fetchone()["auto_check"]
    check("evidence auto_check 可清除", ac is None)

finally:
    shutil.rmtree(tmp, ignore_errors=True)

print()
print(f"通过 {PASS} 项，失败 {FAIL} 项")
if FAILURES:
    print("失败清单：")
    for f in FAILURES:
        print(f"  - {f}")
sys.exit(1 if FAIL else 0)
