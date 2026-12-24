# -*- coding: utf-8 -*-
"""
P1 生产就绪修复 —— 回归验证脚本（无头，不启动 GUI）

验证目标：
1. database.get_operation_logs：过滤条件 / 分页 / username 联查
2. export_logs_to_csv：UTF-8 BOM、表头、行数
3. ui.log_audit_dialog / ui.main_window 模块可正常导入（PyQt6 依赖链完整）
4. 角色权限与重启提示代码已接入 main_window（源级断言）

说明：受管干净 Python 环境无 PyQt6 时，2、3 项自动跳过（在用户环境完整验证）。

运行：python test_p1_features.py
"""
import csv
import os
import sys
import tempfile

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


print("[1/5] 初始化临时数据库与测试数据")
from database import DatabaseManager

tmpdir = tempfile.mkdtemp(prefix="dsra_p1_test_")
db = DatabaseManager(db_path=os.path.join(tmpdir, "p1_test.db"))

# 两个测试用户
conn = db._get_connection()
conn.execute(
    "INSERT INTO users (username, password_hash, role, is_active) VALUES (?, ?, ?, 1)",
    ("alice", "x", "admin"),
)
conn.execute(
    "INSERT INTO users (username, password_hash, role, is_active) VALUES (?, ?, ?, 1)",
    ("bob", "x", "evaluator"),
)
db._close_conn(conn)

# 通过 log_operation 写入 3 条（created_at 为当前时间）
db.log_operation(1, "login", "system", "用户登录", "success")
db.log_operation(2, "update", "interview", "更新访谈结果", "success")
db.log_operation(1, "backup", "system", "备份数据库: test.dbbak", "success")

# 直接 SQL 写入 3 条可控时间的历史记录（覆盖日期过滤）
conn = db._get_connection()
conn.execute(
    "INSERT INTO operation_logs (user_id, operation_type, operation_module, "
    "operation_content, operation_result, created_at) VALUES (?,?,?,?,?,?)",
    (1, "export", "报告生成", "导出评估报告", "success", "2025-01-15 10:00:00"),
)
conn.execute(
    "INSERT INTO operation_logs (user_id, operation_type, operation_module, "
    "operation_content, operation_result, created_at) VALUES (?,?,?,?,?,?)",
    (2, "delete", "risk", "删除风险记录", "success", "2025-06-20 12:30:00"),
)
conn.execute(
    "INSERT INTO operation_logs (user_id, operation_type, operation_module, "
    "operation_content, operation_result, created_at) VALUES (?,?,?,?,?,?)",
    (1, "restore", "system", "恢复数据库", "success", "2025-06-21 09:00:00"),
)
db._close_conn(conn)

print("[2/5] get_operation_logs：全量 / 过滤 / 联查")
rows, total = db.get_operation_logs()
check("total=6", total == 6, f"got {total}")
check("rows page1=6", len(rows) == 6, f"got {len(rows)}")
# log_operation 的 3 条为 CURRENT_TIMESTAMP（最新），其中 backup 最后写入排第一
check("order desc", rows[0]['operation_type'] == 'backup', f"first={rows[0]['operation_type']}")
check("older records after", rows[3]['operation_type'] == 'restore', f"4th={rows[3]['operation_type']}")
check("username joined", all(r.get('username') for r in rows), f"sample={rows[0].get('username')}")

rows, total = db.get_operation_logs(user_id=2)
check("filter user_id=2", total == 2, f"got {total}")

rows, total = db.get_operation_logs(operation_type="backup")
check("filter type=backup", total == 1 and rows[0]['username'] == 'alice')

rows, total = db.get_operation_logs(operation_module="报告")
check("filter module fuzzy", total == 1 and rows[0]['operation_module'] == "报告生成")

rows, total = db.get_operation_logs(start_date="2025-06-01", end_date="2025-06-30")
check("filter date range", total == 2, f"got {total}")

rows, total = db.get_operation_logs(
    user_id=1, operation_type="restore", start_date="2025-06-01", end_date="2025-06-30"
)
check("combined filters", total == 1)

print("[3/5] 分页")
rows, total = db.get_operation_logs(page=1, page_size=2)
check("page1 size=2", len(rows) == 2 and total == 6)
rows, total = db.get_operation_logs(page=3, page_size=2)
check("page3 size=2", len(rows) == 2)
rows, total = db.get_operation_logs(page=4, page_size=2)
check("page4 empty", len(rows) == 0 and total == 6)
rows, total = db.get_operation_logs(page=99, page_size=2)
check("overflow page offset-safe", len(rows) == 0 and total == 6)

# UI 相关导入（受管干净环境无 PyQt6 时跳过）
PYQT_AVAILABLE = True
try:
    from ui.log_audit_dialog import export_logs_to_csv, OPERATION_TYPES, LogAuditDialog  # noqa: F401
    from ui.main_window import MainWindow  # noqa: F401
except ModuleNotFoundError as e:
    if 'PyQt6' not in str(e):
        raise
    PYQT_AVAILABLE = False
    print("  [SKIP] 当前环境无 PyQt6，UI 相关断言跳过（将在用户环境完整验证）")

if PYQT_AVAILABLE:
    print("[4/5] CSV 导出（UTF-8 BOM + 表头 + 行数）")
    rows, total = db.get_operation_logs(page_size=1000)
    csv_path = os.path.join(tmpdir, "logs.csv")
    count = export_logs_to_csv(rows, csv_path)
    check("csv row count", count == total == 6, f"count={count} total={total}")

    with open(csv_path, "rb") as f:
        head = f.read(3)
    check("csv bom", head == b'\xef\xbb\xbf', f"head={head!r}")
    with open(csv_path, "r", encoding="utf-8-sig") as f:
        content = f.read()
    reader = list(csv.reader(content.splitlines()))
    check("csv header", reader[0][0] == "时间" and reader[0][1] == "用户", f"got {reader[0]}")
    check("csv data rows", len(reader) == 7, f"got {len(reader)}")
    check("csv backup row", any(r[2] == 'backup' for r in reader[1:]))

    print("[5/5] UI 模块导入与权限/重启代码接入")
    check("import ui modules", True)
    import inspect
    src = inspect.getsource(MainWindow)
    check("role gating wired", "_apply_role_permissions" in src and "_admin_actions" in src)
    check("restart prompt wired", "_restart_application" in src and "是否立即重启" in src)
    check("backup/restore audited", "_log_operation('backup'" in src)
    check("menu has log audit", "日志审计" in src and "_show_log_audit" in src)
else:
    print("[4/5] [SKIP] CSV 导出（依赖 PyQt6）")
    print("[5/5] [SKIP] UI 模块导入（依赖 PyQt6）")

print()
print(f"===== RESULT: PASS={PASS} FAIL={FAIL} =====")
if FAILURES:
    print("FAILED ITEMS:")
    for f in FAILURES:
        print(" -", f)
sys.exit(1 if FAIL else 0)
