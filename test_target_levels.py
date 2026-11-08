# -*- coding: utf-8 -*-
"""
P5 评估对象三层面（企业/业务系统/个人信息）回归验证

1. 新库 DDL：target_type 三值 CHECK，'业务系统' 可写入
2. 旧库迁移：两值 CHECK 存量表自动重建为三值，存量数据保留
3. 批量保存 target_type='业务系统' 落库
4. UI 源级断言：评估对象下拉含三个选项

运行：python test_target_levels.py
"""
import os
import sys
import sqlite3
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


def table_sql(db_path, table):
    conn = sqlite3.connect(db_path)
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    conn.close()
    return row[0] if row else ""


print("[1/4] 新库：三值 CHECK + 业务系统可写入")
from database import DatabaseManager

tmpdir = tempfile.mkdtemp(prefix="dsra_p5_")
db_path_new = os.path.join(tmpdir, "p5_new.db")
db = DatabaseManager(db_path=db_path_new)
sql = table_sql(db_path_new, "interview_results")
check("new ddl has 3-level check", "业务系统" in sql and "个人信息" in sql and "企业" in sql)

conn = db._get_connection()
conn.execute("INSERT INTO projects (name, organization, status) VALUES ('P5项目', '测试单位', 'in_progress')")
conn.execute("INSERT INTO users (username, password_hash, role) VALUES ('admin', 'x', 'admin')")
conn.execute(
    "INSERT INTO interview_items (item_code, major_category, sub_category, content) "
    "VALUES ('P5-001', '数据安全管理', '制度', '是否对网络进行分区分域，边界配置安全策略?')"
)
conn.commit()
db._close_conn(conn)

# 业务系统层面保存（批量接口）
mapping = db.save_interview_results_batch(
    1,
    [{"item_id": 1, "target_type": "业务系统", "result": "符合",
      "risk_level": "低", "notes": "业务系统层面评估"}],
    user_id=1,
)
check("biz-system save ok", len(mapping) == 1)

conn = db._get_connection()
row = conn.execute(
    "SELECT target_type FROM interview_results WHERE item_id=1"
).fetchone()
db._close_conn(conn)
check("biz-system persisted", row['target_type'] == "业务系统", f"got {row['target_type']}")

# 两值仍在
db.save_interview_results_batch(
    1, [{"item_id": 1, "target_type": "个人信息", "result": "部分符合",
         "risk_level": "中", "notes": "更新"}], user_id=1
)
conn = db._get_connection()
row = conn.execute("SELECT target_type FROM interview_results WHERE item_id=1").fetchone()
db._close_conn(conn)
check("update to personal-info ok", row['target_type'] == "个人信息")

print("[2/4] 旧库迁移：两值 CHECK 存量表 + 存量数据 → 自动重建为三值")
old_path = os.path.join(tmpdir, "p5_legacy.db")
conn = sqlite3.connect(old_path)
conn.execute('''
    CREATE TABLE interview_results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL,
        item_id INTEGER NOT NULL,
        target_type TEXT DEFAULT '企业' CHECK (target_type IN ('企业', '个人信息')),
        result TEXT NOT NULL CHECK (result IN ('符合', '部分符合', '不符合', '不适用')),
        risk_level TEXT,
        notes TEXT,
        created_by INTEGER,
        updated_by INTEGER,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
        FOREIGN KEY (item_id) REFERENCES interview_items(id),
        FOREIGN KEY (created_by) REFERENCES users(id),
        FOREIGN KEY (updated_by) REFERENCES users(id),
        UNIQUE(project_id, item_id)
    )
''')
conn.execute("INSERT INTO interview_results (project_id, item_id, target_type, result) VALUES (1, 1, '企业', '符合')")
conn.commit()
conn.close()

db_legacy = DatabaseManager(db_path=old_path)
legacy_sql = table_sql(old_path, "interview_results")
check("legacy rebuilt with 3-level", "业务系统" in legacy_sql)
conn = sqlite3.connect(old_path)
legacy_rows = conn.execute("SELECT id, target_type FROM interview_results").fetchall()
conn.close()
check("legacy data preserved", len(legacy_rows) == 1 and legacy_rows[0][1] == "企业", f"rows={legacy_rows}")

# 迁移后可写业务系统
conn = sqlite3.connect(old_path)
conn.execute("INSERT INTO interview_results (project_id, item_id, target_type, result) VALUES (1, 2, '业务系统', '不符合')")
conn.commit()
conn.close()
check("legacy accepts biz-system", True)

print("[3/4] UI 源级断言：评估对象下拉三选项")
import inspect
from ui.interview_item_widget import InterviewItemWidget
src = inspect.getsource(InterviewItemWidget)
check("combo has 3 levels", 'addItems(["企业", "业务系统", "个人信息"])' in src)

print("[4/4] 真实库预检（只读）：存量库 CHECK 状态")
real_db = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "dsra.db")
if os.path.exists(real_db):
    real_sql = table_sql(real_db, "interview_results")
    needs = "业务系统" not in real_sql
    print(f"  真实库当前 CHECK 含业务系统: {not needs}（{'需要' if needs else '无需'}迁移，下次启动自动执行）")
else:
    print("  真实库不存在，跳过")

print()
print(f"===== RESULT: PASS={PASS} FAIL={FAIL} =====")
if FAILURES:
    print("FAILED ITEMS:")
    for f in FAILURES:
        print(" -", f)
sys.exit(1 if FAIL else 0)
