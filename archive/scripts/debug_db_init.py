"""调试数据库连接初始化问题"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import DatabaseManager

print("=" * 60)
print("调试数据库连接初始化")
print("=" * 60)

print("\n1. 创建DatabaseManager实例...")
db = DatabaseManager()
print(f"   [OK] DatabaseManager创建成功")
print(f"   类型: {type(db)}")
print(f"   是否有db_path属性: {hasattr(db, 'db_path')}")

print("\n2. 检查db属性...")
if hasattr(db, 'db'):
    if db.db is not None:
        print(f"   [OK] db属性已初始化")
        print(f"   db类型: {type(db.db)}")
    else:
        print(f"   [ERROR] db属性为None!")
        print(f"   这是 InterviewWidget中 self.db is None 的原因")
else:
    print(f"   [WARNING] DatabaseManager没有db属性")

print("\n3. 测试获取连接...")
try:
    conn = db._get_connection()
    print(f"   [OK] 成功获取连接")
    print(f"   连接类型: {type(conn)}")
    conn.close()
except Exception as e:
    print(f"   [ERROR] 获取连接失败: {e}")
    import traceback
    traceback.print_exc()

print("\n4. 检查InterviewWidget的db传递...")
print("   让我查看InterviewWidget如何接收db参数")

# 读取InterviewWidget的初始化代码
with open('ui/interview_widget.py', 'r', encoding='utf-8') as f:
    content = f.read()
    # 查找__init__方法
    start = content.find('def __init__(self')
    if start != -1:
        # 找到方法的结束位置
        end = content.find('\n    def ', start + 1)
        if end == -1:
            end = start + 500
        init_code = content[start:end]
        print("\n   InterviewWidget.__init__方法:")
        print("   " + "\n   ".join(init_code.split('\n')[:20]))

print("\n" + "=" * 60)
