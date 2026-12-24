# -*- coding: utf-8 -*-
"""
优化清单验收测试（对应 .project/analysis/py-优化清单.md 第 1~4 批）

覆盖：O1 WAL / O11 登录锁定 / O17 迁移前备份 / O12 加密备份往返 /
O21 版本一致 / O3 惰性加载与 O20 门禁源级断言 / O19 单实例源级断言 /
O16 异常钩子源级断言 / O2 后台导出源级断言

运行：python test_optimizations.py（独立脚本，退出码 0=全通过）
"""

import json
import os
import shutil
import sqlite3
import sys
import tempfile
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


BASE = tempfile.mkdtemp(prefix="dsra_opt_")

from database import DatabaseManager
import config

print("[1/7] O1 WAL 模式")
db1 = DatabaseManager(db_path=os.path.join(BASE, "o1.db"))
conn = db1._get_connection()
mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
conn.close()
check("journal_mode = wal", str(mode).lower() == "wal", f"mode={mode}")

print("[2/7] O11 登录失败锁定")
db2 = DatabaseManager(db_path=os.path.join(BASE, "o11.db"))
db2.create_default_admin()
for _ in range(5):
    db2.register_login_failure("admin")
locked, msg = db2.is_login_locked("admin")
check("连续 5 次失败 → 锁定", locked, msg)
check("提示含剩余分钟", "分钟" in msg)
db2.clear_login_failures("admin")
locked_after, _ = db2.is_login_locked("admin")
check("成功登录清零解锁", locked_after is False)

print("[3/7] O17 迁移前自动备份")
# 预置一个带内容的库（含 users 表），再触发一次迁移路径
db3_path = os.path.join(BASE, "o17.db")
db3 = DatabaseManager(db_path=db3_path)
conn = sqlite3.connect(db3_path)
conn.execute("INSERT INTO users (username, password_hash, role) VALUES ('u1','x','evaluator')")
conn.commit()
conn.close()
time.sleep(0.05)
# 显式触发迁移前备份（首次建库时库为空不备份，插入数据后手动触发验证）
db3._pre_upgrade_backup()
backup_dir = os.path.join(os.path.dirname(db3.db_path), "backups")
pre = [p for p in os.listdir(backup_dir) if ".preupgrade." in p] if os.path.isdir(backup_dir) else []
check("迁移前备份已生成", len(pre) >= 1, f"backups={os.listdir(backup_dir) if os.path.isdir(backup_dir) else '无'}")
backup_file = os.path.join(backup_dir, pre[0]) if pre else ""
check("备份为有效 SQLite 头",
      backup_file and os.path.getsize(backup_file) > 0
      and open(backup_file, "rb").read(16) == b"SQLite format 3\x00")

print("[4/7] O12 加密备份往返")
db4 = DatabaseManager(db_path=os.path.join(BASE, "o12.db"))
db4.create_default_admin()
bk = os.path.join(BASE, "o12.bak")
info = db4.backup_database(bk)
check("备份为加密格式（DSRA-ENC2）",
      open(bk, "rb").read(10) == b"DSRA-ENC2:" and info.get("encrypted") is True)
# 改动源库后恢复
conn = sqlite3.connect(db4.db_path)
conn.execute("UPDATE users SET username='changed' WHERE id=1")
conn.commit()
conn.close()
db4.restore_database(bk)
conn = sqlite3.connect(db4.db_path)
name_now = conn.execute("SELECT username FROM users WHERE id=1").fetchone()[0]
conn.close()
check("加密备份恢复还原数据", name_now == "admin")

print("[5/7] O21 版本一致")
check("config.VERSION = 1.1.0", config.VERSION == "1.1.0")
from ui import main_window as mw_mod
mw_src = open(os.path.join(os.path.dirname(os.path.abspath(mw_mod.__file__)), "main_window.py"),
              encoding="utf-8").read()
check("关于框引用 config.VERSION（非硬编码）",
      "from config import WINDOW_TITLE, VERSION" in mw_src
      and '<p><b>版本:</b> 1.1.0</p>' not in mw_src)
check("窗口标题由 config 生成", config.WINDOW_TITLE.endswith("v1.1.0"))

print("[6/7] O3/O19/O16/O2 源级断言")
o3_src = open(os.path.join(os.path.dirname(os.path.abspath(mw_mod.__file__)), "main_window.py"),
              encoding="utf-8").read()
check("O3 惰性加载标记", "_lazy_modules" in o3_src and "dsra_placeholder" in o3_src)
check("O20 全局项目选择器", "_load_global_projects" in o3_src and "_on_global_new_project" in o3_src)
check("O13 闲置锁屏", "_on_idle_timeout" in o3_src and "IDLE_TIMEOUT_MINUTES" in o3_src)
main_src = open(os.path.join(os.path.dirname(os.path.abspath(mw_mod.__file__)), "..", "main.py"),
                encoding="utf-8").read()
check("O19 单实例互斥", "_acquire_single_instance" in main_src and "--multi" in main_src)
check("O16 全局异常钩子", "_global_excepthook" in main_src and "qInstallMessageHandler" in main_src)
rep_src = open(os.path.join(os.path.dirname(os.path.abspath(mw_mod.__file__)), "report_generation_widget.py"),
               encoding="utf-8").read()
check("O2 后台导出线程", "class ExportWorker" in rep_src and "_report_data_frozen" in rep_src)

print("[7/7] O1 连接失败锁释放回归（R1 不受 O1 影响）")
import sqlite3 as _sq
db7 = DatabaseManager(db_path=os.path.join(BASE, "o1b.db"))
_orig = _sq.connect
_sq.connect = lambda *a, **k: (_ for _ in ()).throw(_sq.OperationalError("x"))
try:
    db7._get_connection()
except Exception:
    pass
finally:
    _sq.connect = _orig
lock_free = db7._lock.acquire(blocking=False)
if lock_free:
    db7._lock.release()
check("R1 锁释放回归不破坏", lock_free)

print("[8/7] O15 日志哈希链（写入/校验/篡改检出）")
db8 = DatabaseManager(db_path=os.path.join(BASE, "o15.db"))
db8.create_default_admin()
id1 = db8.log_operation(1, "t", "m", "第一条", "success")
id2 = db8.log_operation(1, "t", "m", "第二条", "success")
r = db8.verify_operation_log_chain()
check("O15 链写入后校验通过", r["ok"] and r["checked"] == 2, f"{r}")
# 篡改第二条内容（模拟直接改库）
conn = sqlite3.connect(db8.db_path)
conn.execute("UPDATE operation_logs SET operation_content='篡改' WHERE id=?", (id2,))
conn.commit()
conn.close()
r2 = db8.verify_operation_log_chain()
check("O15 篡改被检出", not r2["ok"] and id2 in r2["broken"], f"{r2}")
# 恢复：改回原内容后链应重新通过（重新写入正确哈希由 O15 写入方保证，此处直接恢复内容）
conn = sqlite3.connect(db8.db_path)
conn.execute("UPDATE operation_logs SET operation_content='第二条' WHERE id=?", (id2,))
conn.commit()
conn.close()
r3 = db8.verify_operation_log_chain()
check("O15 恢复后链重新完整", r3["ok"], f"{r3}")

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
