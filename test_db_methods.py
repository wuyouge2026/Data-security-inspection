"""测试数据库方法"""
from database import DatabaseManager

db = DatabaseManager()

# 测试获取访谈项
print("测试 get_interview_items():")
try:
    items = db.get_interview_items()
    print(f"  成功获取 {len(items)} 条访谈项")
    if items:
        print(f"  第一条: {items[0]['item_code']} - {items[0]['major_category']}")
except Exception as e:
    print(f"  错误: {e}")
    import traceback
    traceback.print_exc()

# 测试获取项目列表
print("\n测试获取项目列表:")
try:
    conn = db._get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, name, organization FROM projects WHERE status != 'deleted'")
    projects = cursor.fetchall()
    conn.close()
    print(f"  成功获取 {len(projects)} 个项目")
except Exception as e:
    print(f"  错误: {e}")
    import traceback
    traceback.print_exc()
