"""直接查询数据库"""
from database import DatabaseManager

db = DatabaseManager()

conn = db._get_connection()
cursor = conn.cursor()

# 直接查询数据库
cursor.execute('SELECT item_code, major_category, sub_category FROM interview_items LIMIT 5')
rows = cursor.fetchall()

print("直接查询数据库前5条:")
for row in rows:
    print(f"  {dict(row)}")

conn.close()
