# -*- coding: utf-8 -*-
"""
报告导出回归用例（P2）—— 无头（QT_QPA_PLATFORM=offscreen）真实生成 Word/PDF

验证目标：
1. ReportGenerationWidget 可在无显示环境下实例化并加载项目数据
2. _export_to_word 生成合法 .docx（zip 容器 + word/document.xml + 正文包含项目名）
3. _export_to_pdf 生成合法 PDF（%PDF- 头 + 文件非空）
4. 报告内容包含 seed 数据（风险描述、等级），确保数据链路贯通

运行：python test_report_export.py
"""
import os
import sys
import tempfile
import zipfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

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


print("[1/4] 环境与 seed 数据")
from PyQt6.QtWidgets import QApplication, QMessageBox
from database import DatabaseManager
from models import User
from ui.report_generation_widget import ReportGenerationWidget

tmpdir = tempfile.mkdtemp(prefix="dsra_report_test_")
db = DatabaseManager(db_path=os.path.join(tmpdir, "report_test.db"))

conn = db._get_connection()
cur = conn.cursor()
cur.execute(
    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
    ("admin", "seed-not-a-real-hash", "admin"),
)
admin_uid = cur.lastrowid
cur.execute(
    "INSERT INTO projects (name, organization, assessment_scope, status) VALUES (?, ?, ?, ?)",
    ("测试单位A", "测试单位A有限公司", "核心业务系统数据安全", "in_progress"),
)
project_id = cur.lastrowid
risk_seeds = [
    ("数据安全管理", "制度缺失", "数据分类分级制度未建立，存在未授权访问风险"),
    ("数据安全技术", "明文传输", "敏感数据传输未加密，存在窃听泄露风险"),
]
risk_ids = []
for dim, cat, desc in risk_seeds:
    cur.execute(
        "INSERT INTO risks (project_id, risk_dimension, risk_category, risk_description, "
        "risk_source, affected_assets, current_measures) VALUES (?,?,?,?,?,?,?)",
        (project_id, dim, cat, desc, "访谈发现", "业务系统A", "部分防火墙策略"),
    )
    risk_ids.append(cur.lastrowid)
cur.execute(
    "INSERT INTO risk_analysis (risk_id, hazard_level, likelihood, risk_score, risk_level, analyzed_by) "
    "VALUES (?,?,?,?,?,?)",
    (risk_ids[0], 4, 4, 16, "high", admin_uid),
)
cur.execute(
    "INSERT INTO risk_analysis (risk_id, hazard_level, likelihood, risk_score, risk_level, analyzed_by) "
    "VALUES (?,?,?,?,?,?)",
    (risk_ids[1], 3, 2, 6, "medium", admin_uid),
)
cur.execute(
    "INSERT INTO assessment_team (project_id, name, department, position, role, task_allocation) "
    "VALUES (?,?,?,?,?,?)",
    (project_id, "张三", "安全部", "高级工程师", "组长", "整体统筹"),
)
conn.commit()
db._close_conn(conn)
print(f"  seed project_id={project_id}, risks={len(risk_ids)}")

print("[2/4] 实例化报告组件并加载数据")
app = QApplication.instance() or QApplication(sys.argv)

# 拦截弹窗，避免无头模式下阻塞
QMessageBox.information = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok)
QMessageBox.warning = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok)
QMessageBox.critical = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok)
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)

user = User(id=1, username="admin", role="admin")
widget = ReportGenerationWidget(db, user, parent=None)
widget.set_current_project(project_id)
check("load_report_data", widget._load_report_data() is True)

print("[3/4] Word 导出")
word_path = os.path.join(tmpdir, "test_report.docx")
widget._export_to_word(word_path)
check("docx exists", os.path.exists(word_path) and os.path.getsize(word_path) > 0)
check("docx is zip", zipfile.is_zipfile(word_path))
with zipfile.ZipFile(word_path) as zf:
    names = zf.namelist()
    check("docx has document.xml", "word/document.xml" in names, f"missing in {names[:6]}")
    body = zf.read("word/document.xml").decode("utf-8", errors="ignore")
check("docx contains project name", "测试单位A" in body)
check("docx contains risk desc", "数据分类分级制度未建立" in body)
check("docx contains risk level", "高" in body)

print("[4/4] PDF 导出")
pdf_path = os.path.join(tmpdir, "test_report.pdf")
widget._export_to_pdf(pdf_path)
check("pdf exists", os.path.exists(pdf_path) and os.path.getsize(pdf_path) > 0,
      f"size={os.path.getsize(pdf_path) if os.path.exists(pdf_path) else 'N/A'}")
with open(pdf_path, "rb") as f:
    head = f.read(5)
check("pdf header", head == b"%PDF-", f"head={head!r}")

print()
print(f"===== RESULT: PASS={PASS} FAIL={FAIL} =====")
if FAILURES:
    print("FAILED ITEMS:")
    for f in FAILURES:
        print(" -", f)
sys.exit(1 if FAIL else 0)
