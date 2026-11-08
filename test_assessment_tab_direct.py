"""直接测试访谈评估选项卡的加载"""
import sys
import os
from PyQt6.QtWidgets import QApplication
os.environ['QT_QPA_PLATFORM'] = 'offscreen'

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import DatabaseManager
from ui.interview_widget import InterviewWidget

print("=" * 60)
print("测试访谈评估选项卡")
print("=" * 60)

# 初始化数据库
print("\n1. 初始化数据库...")
db = DatabaseManager()
# 数据库会在首次访问时自动创建表
conn = db._get_connection()
conn.close()
db.create_default_admin()
print("   [OK] 数据库初始化完成")

# 创建应用
print("\n2. 创建应用...")
app = QApplication(sys.argv)
print("   [OK] 应用创建成功")

# 创建一个简单的用户对象
print("\n3. 创建测试用户对象...")
from types import SimpleNamespace
user = SimpleNamespace(
    id=1,
    username="admin",
    role="admin"
)
print(f"   [OK] 创建用户: {user.username}")

# 创建访谈组件
print("\n4. 创建访谈组件...")
try:
    widget = InterviewWidget(db, user)
    print("   [OK] 访谈组件创建成功")
except Exception as e:
    print(f"   [ERROR] 访谈组件创建失败: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# 检查评估选项卡
print("\n5. 检查评估选项卡...")

# 检查项目组合框
if hasattr(widget, 'project_combo'):
    project_count = widget.project_combo.count()
    print(f"   [OK] 项目组合框存在, 共 {project_count} 项")
    for i in range(min(project_count, 5)):
        print(f"      - 项目 {i}: {widget.project_combo.itemText(i)}")
else:
    print("   [ERROR] 项目组合框不存在")

# 检查评估大项组合框
if hasattr(widget, 'major_category_combo'):
    category_count = widget.major_category_combo.count()
    print(f"   [OK] 评估大项组合框存在, 共 {category_count} 项")
    for i in range(min(category_count, 5)):
        print(f"      - 评估大项 {i}: {widget.major_category_combo.itemText(i)}")
else:
    print("   [ERROR] 评估大项组合框不存在")

# 检查访谈评估容器
if hasattr(widget, 'assessment_container'):
    print("   [OK] 评估容器存在")
else:
    print("   [ERROR] 评估容器不存在")

# 检查访谈项字典
if hasattr(widget, 'assessment_items'):
    print(f"   [OK] 评估项字典存在, 包含 {len(widget.assessment_items)} 个项目")
else:
    print("   [ERROR] 评估项字典不存在")

print("\n" + "=" * 60)
print("测试完成!")
print("=" * 60)

sys.exit(0)
