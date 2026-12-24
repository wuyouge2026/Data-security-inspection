# -*- coding: utf-8 -*-
"""诊断：检查 release 数据库的项目创建状态 + 全部审计日志。"""
import sqlite3
import sys

path = r"D:\AI编程项目\DSRAv2.00411\dsra_software\dsra-go\release\DSRA-Go-v2.0.0\data\dsra-go.db"
conn = sqlite3.connect(path)

print("=== PROJECTS ===")
for r in conn.execute("SELECT id, name, organization, status, created_by FROM projects"):
    print(" ", r)
cnt = conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
print("  COUNT:", cnt)

print("\n=== AUDIT (last 20) ===")
for r in conn.execute(
    "SELECT id, user_id, operation_type, operation_module, operation_content, operation_result "
    "FROM operation_logs ORDER BY id DESC LIMIT 20"):
    print(" ", r)

print("\n=== TABLES ===")
tables = [r[0] for r in conn.execute(
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
print("  COUNT:", len(tables))
print("  NAMES:", sorted(tables))

conn.close()
