# -*- coding: utf-8 -*-
"""检查数据库内容"""
import sys
import io

# 设置UTF-8编码
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

from database import DatabaseManager

db = DatabaseManager()
conn = db._get_connection()
cursor = conn.cursor()

# 查询访谈项数量
cursor.execute('SELECT COUNT(*) FROM interview_items')
count = cursor.fetchone()[0]
print(f"访谈项总数: {count}")

# 查询前10条
cursor.execute('SELECT item_code, major_category, sub_category FROM interview_items LIMIT 10')
rows = cursor.fetchall()

print("\n前10条访谈项:")
for row in rows:
    print(f"  {row[0]} | {row[1]} | {row[2]}")

# 查询有多少个不同的大类
cursor.execute('SELECT DISTINCT major_category FROM interview_items')
categories = cursor.fetchall()
print(f"\n评估大类数量: {len(categories)}")
for cat in categories:
    print(f"  - {cat[0]}")

conn.close()
