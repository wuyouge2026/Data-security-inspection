"""测试项目查询"""
from database import DatabaseManager

db = DatabaseManager()
conn = db._get_connection()
cursor = conn.cursor()

# 查询项目
cursor.execute("SELECT id, name, organization FROM projects WHERE status != 'deleted'")
projects = cursor.fetchall()

print(f'项目查询结果: {len(projects)} 个项目')
for p in projects:
    print(f'  - ID:{p["id"]}, 名称:{p["name"]}, 组织:{p["organization"]}')

# 查询评估大项
items = db.get_interview_items()
categories = sorted(set(item['major_category'] for item in items if item.get('major_category')))
print(f'\n评估大项: {len(categories)} 个')
for cat in categories:
    count = len([i for i in items if i.get('major_category') == cat])
    print(f'  - {cat}: {count} 条')

conn.close()
