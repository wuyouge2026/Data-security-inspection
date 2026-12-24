# -*- coding: utf-8 -*-
"""GUI 启动冒烟的数据库内容校验。"""
import sqlite3
import sys

conn = sqlite3.connect(r"D:\AI编程项目\DSRAv2.00411\dsra_software\dsra-go\build\bin\data\dsra-go.db")
tables = [r[0] for r in conn.execute(
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
users = conn.execute("SELECT username, role FROM users").fetchall()
items = conn.execute("SELECT COUNT(*) FROM interview_items").fetchone()[0]
conn.close()

ok = True
print("TABLES:", len(tables))
if len(tables) < 27:
    print("  [FAIL] 表数量不足")
    ok = False
print("USERS:", users)
if ("admin", "admin") not in [tuple(u) for u in users]:
    print("  [FAIL] 默认管理员未创建")
    ok = False
print("INTERVIEW_ITEMS:", items)
if items < 169:
    print("  [FAIL] 题库未自动导入")
    ok = False
print("GUI-SMOKE DB CHECK:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
