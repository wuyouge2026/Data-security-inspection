"""简化版测试"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import DatabaseManager

print("1. 初始化数据库...")
db = DatabaseManager()
conn = db._get_connection()
conn.close()
db.create_default_admin()
print("   [OK] 完成")

print("\n2. 测试 _load_projects 逻辑...")
try:
    conn = db._get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, name, organization FROM projects WHERE status != 'deleted'")
    projects = cursor.fetchall()
    conn.close()
    print(f"   [OK] 查询到 {len(projects)} 个项目")
    for p in projects:
        print(f"      - {p['name']} ({p['organization']})")
except Exception as e:
    print(f"   [ERROR] {e}")

print("\n3. 测试 _load_major_categories 逻辑...")
try:
    items = db.get_interview_items()
    if not items:
        print("   [WARNING] 没有访谈项")
    else:
        categories = sorted(set(item['major_category'] for item in items if item.get('major_category')))
        print(f"   [OK] 查询到 {len(categories)} 个评估大项")
        for cat in categories:
            count = len([i for i in items if i.get('major_category') == cat])
            print(f"      - {cat}: {count} 条")
except Exception as e:
    print(f"   [ERROR] {e}")

print("\n测试完成!")
