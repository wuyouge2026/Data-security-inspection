"""测试修复后的加载方法(无GUI版本)"""
from database import DatabaseManager
from models import User

# 创建数据库
db = DatabaseManager()

# 创建测试用户
test_user = User(id=1, username='test', password_hash='test', role='admin')

# 只测试数据库方法,不测试UI
print("测试 DatabaseManager.get_interview_items()...")
try:
    items = db.get_interview_items()
    print(f"[OK] 成功获取 {len(items)} 条访谈项")
except Exception as e:
    print(f"[ERROR] 失败: {e}")

print("\n测试查询项目...")
try:
    conn = db._get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, name, organization FROM projects WHERE status != 'deleted'")
    projects = cursor.fetchall()
    conn.close()
    print(f"[OK] 成功查询到 {len(projects)} 个项目")
    for project in projects:
        print(f"  - {dict(project)}")
except Exception as e:
    print(f"[ERROR] 失败: {e}")

print("\n所有测试完成!")
