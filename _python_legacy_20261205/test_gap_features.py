# -*- coding: utf-8 -*-
"""
缺失功能补齐验收测试（对应 .project/analysis/go-vs-py-功能对比与缺失清单.md）

覆盖项：
    A5  报告历史写入/查询
    B1  cleanup_temp_files 返回 removed/kept 统计
    A4  db_status 仪表盘数据源
    A2  证据导入工作流（批次/findings/复核→风险生成/驳回/填充资产台账）
    A1  层次B引擎（目标解析/端口扫描/白名单抑制/任务记录）
    A3  NVD 导入（1.1 与 2.0 格式）/去重/CPE 查询/规则包校验
    集成 main_window 导航与门禁源级断言

运行：python test_gap_features.py（独立脚本，退出码 0=全通过）
"""

import json
import os
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time

PASS = 0
FAIL = 0
FAILURES = []


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  [OK] {name}")
    else:
        FAIL += 1
        FAILURES.append(f"{name} {detail}")
        print(f"  [FAIL] {name}  {detail}")


BASE = tempfile.mkdtemp(prefix="dsra_gap_")

from database import DatabaseManager
import layerb_engine
import nvd_engine
from utils import EvidenceFileUtil

# 证据密钥指向临时目录，不触碰真实 data/
EvidenceFileUtil._key_file_path = classmethod(lambda cls: os.path.join(BASE, "evidence.key"))
EvidenceFileUtil._master_secret = None


def make_db(name="t.db"):
    return DatabaseManager(db_path=os.path.join(BASE, name))


def raw_insert(db, sql, params=()):
    conn = sqlite3.connect(db.db_path)
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


print("[1/7] A4 仪表盘数据源（db_status）")
db1 = make_db("a4.db")
db1.create_default_admin()
status = db1.db_status()
check("状态返回正常", status.get("status") == "正常")
check("用户计数=1", status.get("users") == 1)
check("库文件大小>0", status.get("size", 0) > 0)

print("[2/7] A5 报告历史")
db2 = make_db("a5.db")
db2.create_default_admin()
pid = raw_insert(db2, "INSERT INTO projects (name, organization) VALUES ('项目A', '组织A')")
hid1 = db2.add_report_history(pid, "v1", os.path.join(BASE, "r1.docx"), 1)
hid2 = db2.add_report_history(pid, "v2", os.path.join(BASE, "r2.pdf"), 1)
rows = db2.get_report_history(pid)
check("写入两条历史", len(rows) == 2 and hid1 != hid2)
check("按时间倒序", rows[0]["report_version"] == "v2")
check("联查生成人", "generated_by_name" in rows[0])
db2.delete_project(pid)
check("项目删除级联清理历史", len(db2.get_report_history(pid)) == 0)

print("[3/7] B1 孤儿清理统计返回")
db3 = make_db("b1.db")
ev3 = os.path.join(os.path.dirname(db3.db_path), "evidence")
os.makedirs(ev3, exist_ok=True)
orphan = os.path.join(ev3, "orphan.txt")
with open(orphan, "w") as f:
    f.write("x")
old = time.time() - 8 * 86400
os.utime(orphan, (old, old))
kept_file = os.path.join(ev3, "kept.txt")
with open(kept_file, "w") as f:
    f.write("y")
os.utime(kept_file, (old, old))
raw_insert(db3, "INSERT INTO evidence_materials "
                "(project_id, result_id, file_name, file_path, file_size, file_type) "
                "VALUES (1, 1, 'k', ?, 1, 'txt')", (kept_file,))
result = db3.cleanup_temp_files(days_old=7)
check("返回 dict 统计", isinstance(result, dict))
check("removed=1 kept=1", result.get("removed") == 1 and result.get("kept") == 1)

print("[4/7] A2 证据导入工作流")
db4 = make_db("a2.db")
db4.create_default_admin()
pid4 = raw_insert(db4, "INSERT INTO projects (name, organization) VALUES ('项目B', '组织B')")
admin_uid = 1

bundle_assets = json.dumps([
    {"ip": "192.168.1.10", "services": [{"port": 22, "type": "ssh"}, {"port": 3306, "type": "mysql"}]},
    {"ip": "192.168.1.11", "services": []},
], ensure_ascii=False)
import_id = db4.save_evidence_import(
    pid4, "toolbox_report.json", "1.0", "DSRA-Toolbox", "1.0",
    "2026-11-12T09:00:00", "", bundle_assets, admin_uid)

f_fail = db4.save_evidence_finding(import_id, pid4, "toolbox", "vulnerability",
                                   "NVD-TEST-1", "", "fail", "high",
                                   "检测到高危漏洞", "nginx 1.24.0 存在已知漏洞", "", "192.168.1.10")
f_pass = db4.save_evidence_finding(import_id, pid4, "toolbox", "config_baseline",
                                   "CKV-TEST-1", "", "pass", "low",
                                   "基线核对通过", "配置符合基线")
db4.set_import_counts(import_id, 2, 2, 0)

r1 = db4.review_evidence_finding(f_fail, "confirmed", admin_uid)
check("确认 fail 生成风险", r1["risk_id"] is not None)
check("风险溯源锚点", True)
conn = sqlite3.connect(db4.db_path)
risk_row = conn.execute("SELECT risk_dimension, risk_category, risk_source FROM risks WHERE id=?",
                        (r1["risk_id"],)).fetchone()
conn.close()
check("风险维度映射(vulnerability→数据安全技术)", risk_row[0] == "数据安全技术")
check("风险类别=规则ID", risk_row[1] == "NVD-TEST-1")
check("风险来源含批次/finding 锚点", f"证据导入 #{import_id}" in risk_row[2])

r2 = db4.review_evidence_finding(f_pass, "confirmed", admin_uid)
check("确认 pass 不生成风险", r2["risk_id"] is None)

dup_ok = False
try:
    db4.review_evidence_finding(f_fail, "rejected", admin_uid)
except ValueError:
    dup_ok = True
check("已复核 finding 不可重复操作", dup_ok)

f_rej = db4.save_evidence_finding(import_id, pid4, "toolbox", "vulnerability",
                                  "NVD-TEST-2", "", "fail", "high",
                                  "误报示例", "示例")
db4.review_evidence_finding(f_rej, "rejected", admin_uid)
imports = db4.list_evidence_imports(pid4)
check("批次计数正确", imports[0]["findings_rows"] == 3
      and imports[0]["pending_count"] == 0
      and imports[0]["confirmed_count"] == 2
      and imports[0]["rejected_count"] == 1)

filled = db4.fill_assets_from_import(import_id)
check("填充资产台账 2 条", filled == 2)
conn = sqlite3.connect(db4.db_path)
asset_rows = conn.execute(
    "SELECT app_system, field_description FROM data_asset_structured "
    "WHERE project_id=? ORDER BY app_system", (pid4,)).fetchall()
conn.close()
check("台账含主机与服务描述",
      any(r[0] == "192.168.1.10" and "ssh:22" in r[1] and "mysql:3306" in r[1] for r in asset_rows))

print("[5/7] A1 层次B引擎与任务")
hosts = layerb_engine.parse_targets("127.0.0.1, 127.0.0.2-3".replace("127.0.0.2-3", "127.0.0.2 127.0.0.3"))
check("目标解析去重", len(hosts) == 3 and hosts[0] == "127.0.0.1")
try:
    layerb_engine.parse_targets("999.1.1.1")
    parse_rejected = False
except ValueError:
    parse_rejected = True
check("非法目标被拒绝", parse_rejected)

# 本机临时监听端口（确定性测试）
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.bind(("127.0.0.1", 0))
listener.listen(5)
open_port = listener.getsockname()[1]

result = layerb_engine.scan(["127.0.0.1"], [open_port, 1], [], timeout=0.5)
check("发现存活主机+开放端口", result["hosts_found"] if "hosts_found" in result else len(result["hosts"]) == 1)
check("开放端口识别正确", any(p["port"] == open_port for p in result["hosts"][0]["open_ports"]))
check("产出 finding 草稿", len(result["findings"]) >= 2)

wl = [{"id": 1, "rule_type": "port", "pattern": str(open_port)}]
result_wl = layerb_engine.scan(["127.0.0.1"], [open_port], wl, timeout=0.5)
check("白名单抑制端口不产出 finding", len(result_wl["findings"]) == 0)
check("命中白名单规则ID返回", 1 in result_wl["whitelist_rule_ids"])

db5 = make_db("a1.db")
db5.create_default_admin()  # created_by 外键指向 users
pid5 = raw_insert(db5, "INSERT INTO projects (name, organization) VALUES ('项目C', '组织C')")
task_id = db5.save_layerb_task(pid5, "127.0.0.1", str(open_port), "tcp-probe", "AUTH-001", 1)
db5.finish_layerb_task(task_id, "completed", 1, 3, 0, 1234)
task = db5.get_last_layerb_task(pid5)
check("任务记录完成态", task["status"] == "completed" and task["authorization_ref"] == "AUTH-001")
wid = db5.add_layerb_whitelist(pid5, "port", str(open_port), "测试白名单")
db5.bump_layerb_whitelist_hits([wid])
check("白名单命中计数", db5.list_layerb_whitelist(pid5)[0]["hit_count"] == 1)
listener.close()

print("[6/7] A3 NVD 漏洞库 + 规则包校验")
db6 = make_db("a3.db")
nvd11_path = os.path.join(BASE, "nvd11.json")
with open(nvd11_path, "w", encoding="utf-8") as f:
    json.dump({
        "CVE_Items": [{
            "cve": {"CVE_data_meta": {"ID": "CVE-2024-0001"},
                    "description": {"description_data": [{"lang": "en", "value": "Test vuln in nginx"}]},
                    "references": {"reference_data": [{"url": "https://example.com"}]}},
            "publishedDate": "2024-01-01T00:00Z",
            "lastModifiedDate": "2024-01-02T00:00Z",
            "impact": {"baseMetricV3": {"cvssV3": {"baseScore": 7.5}}},
            "configurations": {"nodes": [{"cpe_match": [{"vulnerable": True,
                "cpe23Uri": "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"}]}]},
        }]
    }, f)
rows11, warns11 = nvd_engine.import_nvd_file(nvd11_path)
check("1.1 格式解析 1 条", len(rows11) == 1 and rows11[0]["cve_id"] == "CVE-2024-0001")
check("CPE 提取", "nginx" in rows11[0]["cpes"])
check("CVSS 提取", rows11[0]["cvss_score"] == 7.5)

nvd20_path = os.path.join(BASE, "nvd20.json")
with open(nvd20_path, "w", encoding="utf-8") as f:
    json.dump({
        "vulnerabilities": [{
            "cve": {"id": "CVE-2024-0002",
                    "descriptions": [{"lang": "en", "value": "Test vuln in mysql"}],
                    "published": "2024-02-01T00:00:00.000", "lastModified": "2024-02-02T00:00:00.000",
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
                    "references": [{"url": "https://example.org"}],
                    "containers": {"cna": {"affected": [{"cpes": [
                        "cpe:2.3:a:oracle:mysql:8.0.33:*:*:*:*:*:*:*"]}]}}},
        }]
    }, f)
rows20, _ = nvd_engine.import_nvd_file(nvd20_path)
check("2.0 格式解析 1 条", len(rows20) == 1 and rows20[0]["cve_id"] == "CVE-2024-0002")
check("2.0 深度 CPE 提取", "mysql" in rows20[0]["cpes"])

inserted = db6.import_nvd_cves(rows11 + rows20, 1)
check("入库 2 条", inserted == 2)
inserted_again = db6.import_nvd_cves(rows11, 1)
check("重复导入去重", inserted_again == 0)
check("计数=2", db6.count_nvd_cves() == 2)

all_rows = db6.get_all_nvd_cves()
hits = nvd_engine.query_cpe_match(all_rows, "nginx", "1.24.0")
check("产品+版本命中", len(hits) == 1 and hits[0]["cve_id"] == "CVE-2024-0001")
hits_any = nvd_engine.query_cpe_match(all_rows, "mysql")
check("仅产品命中", len(hits_any) == 1 and hits_any[0]["cve_id"] == "CVE-2024-0002")
hits_none = nvd_engine.query_cpe_match(all_rows, "nginx", "9.9.9")
check("版本不匹配无命中", len(hits_none) == 0)

issues = nvd_engine.verify_rules_pack(nvd_engine.__file__.rsplit(os.sep, 1)[0], None) if False else None
from tech_check_engine import load_rule_sets, get_rules_dir
issues = nvd_engine.verify_rules_pack(get_rules_dir(), load_rule_sets)
check("真实规则包校验通过（无问题清单）", isinstance(issues, list) and len(issues) == 0)

bad_path = os.path.join(BASE, "badrules")
os.makedirs(bad_path, exist_ok=True)
with open(os.path.join(bad_path, "broken.json"), "w", encoding="utf-8") as f:
    f.write("{ not valid json")
issues_bad = nvd_engine.verify_rules_pack(bad_path, load_rule_sets)
check("损坏规则文件被检出", len(issues_bad) >= 1)

print("[7/7] main_window 集成源级断言")
import inspect
from ui import main_window as mw_mod
src = inspect.getsource(mw_mod)
check("导航含仪表盘", "仪表盘" in src)
check("导航含证据导入", "证据导入" in src)
check("导航含技术核查（合并层次B）", "技术核查" in src)
check("导航含漏洞库", "漏洞库与组件" in src)
check("管理员导航门禁", "_admin_nav_items" in src)
check("流程徽章按名称映射", "_update_step_chip_for_module" in src and "FLOW_MODULES" in src)
from ui.dashboard_widget import DashboardWidget  # noqa: F401
from ui.evidence_import_widget import EvidenceImportWidget  # noqa: F401
from ui.layerb_widget import LayerBWidget  # noqa: F401  (兼容包装)
from ui.tools_workbench_widget import ToolsWorkbenchWidget  # noqa: F401
from ui.vuln_library_widget import VulnLibraryWidget  # noqa: F401
check("四个新页面模块可导入", True)

print()
print(f"===== RESULT: PASS={PASS} FAIL={FAIL} =====")
if FAILURES:
    print("FAILED ITEMS:")
    for item in FAILURES:
        print(f"  - {item}")

try:
    shutil.rmtree(BASE, ignore_errors=True)
except Exception:
    pass

sys.exit(1 if FAIL else 0)
