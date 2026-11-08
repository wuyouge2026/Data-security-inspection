"""调试加载逻辑(无GUI版本)"""
from database import DatabaseManager

# 创建数据库
db = DatabaseManager()

print("=" * 60)
print("调试项目列表加载")
print("=" * 60)

# 测试项目查询
print("\n1. 测试项目查询:")
try:
    conn = db._get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, name, organization FROM projects WHERE status != 'deleted'")
    projects = cursor.fetchall()
    conn.close()

    print(f"   [OK] 成功查询到 {len(projects)} 个项目")
    for project in projects:
        print(f"   - ID: {project['id']}, 名称: {project['name']}, 组织: {project['organization']}")
except Exception as e:
    print(f"   [ERROR] 查询失败: {e}")

print("\n" + "=" * 60)
print("调试评估大项加载")
print("=" * 60)

# 测试访谈项查询
print("\n2. 测试访谈项查询:")
try:
    items = db.get_interview_items()
    print(f"   [OK] 成功获取 {len(items)} 条访谈项")

    if items:
        # 统计评估大项
        categories = set()
        for item in items:
            if item.get('major_category'):
                categories.add(item['major_category'])

        sorted_categories = sorted(categories)
        print(f"   评估大项 ({len(sorted_categories)} 个):")
        for category in sorted_categories:
            count = sum(1 for item in items if item.get('major_category') == category)
            print(f"   - {category}: {count} 条")

except Exception as e:
    print(f"   [ERROR] 查询失败: {e}")

print("\n" + "=" * 60)
print("调试完成")
print("=" * 60)
