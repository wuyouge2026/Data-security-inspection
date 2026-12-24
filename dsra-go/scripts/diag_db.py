# -*- coding: utf-8 -*-
"""诊断：检查运行中数据库的状态。"""
import sqlite3
import sys

path = r"D:\AI编程项目\DSRAv2.00411\dsra_software\dsra-go\release\DSRA-Go-v2.0.0\data\dsra-go.db"
conn = sqlite3.connect(path)
uv = conn.execute("PRAGMA user_version").fetchone()[0]
tables = [r[0] for r in conn.execute(
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
users = conn.execute("SELECT id, username FROM users").fetchall()
projects = conn.execute("SELECT id, name, status FROM projects").fetchall()
items = conn.execute("SELECT COUNT(*) FROM interview_items").fetchone()[0]
evi = conn.execute("SELECT COUNT(*) FROM evidence_imports").fetchone()[0]
results = conn.execute("SELECT COUNT(*) FROM interview_results").fetchone()[0]
print("USER_VERSION:", uv)
print("TABLES:", len(tables))
print("USERS:", users)
print("PROJECTS:", projects)
print("ITEMS:", items)
print("RESULTS:", results)
print("EVIDENCE_IMPORTS:", evi)
conn.close()
