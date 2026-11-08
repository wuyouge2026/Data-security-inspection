"""验证组合框是否正常工作"""
import os
os.environ['PYTHONIOENCODING'] = 'utf-8'

from PyQt6.QtWidgets import QApplication
from database import DatabaseManager
from ui.interview_widget import InterviewWidget
from models import User

# 创建应用
app = QApplication([])

# 创建数据库
db = DatabaseManager()

# 创建测试用户
test_user = User(id=1, username='test', password_hash='test', role='admin')

# 创建 InterviewWidget
print("=" * 60)
print("测试访谈评估选项卡")
print("=" * 60)

widget = InterviewWidget(db, test_user)
widget.show()

# 强制刷新UI
app.processEvents()

# 检查项目组合框
print("\n1. 检查项目组合框:")
if hasattr(widget, 'project_combo'):
    count = widget.project_combo.count()
    print(f"   项目数量: {count}")
    for i in range(count):
        text = widget.project_combo.itemText(i)
        data = widget.project_combo.itemData(i)
        print(f"   [{i}] {text} (ID: {data})")
else:
    print("   [ERROR] project_combo 不存在!")

# 检查评估大项组合框
print("\n2. 检查评估大项组合框:")
if hasattr(widget, 'major_category_combo'):
    count = widget.major_category_combo.count()
    print(f"   评估大项数量: {count}")
    for i in range(count):
        text = widget.major_category_combo.itemText(i)
        data = widget.major_category_combo.itemData(i)
        print(f"   [{i}] {text} (值: {data})")
else:
    print("   [ERROR] major_category_combo 不存在!")

print("\n" + "=" * 60)
print("验证完成!")
print("=" * 60)
print("\n请检查GUI窗口中是否显示项目和评估大项选项")
print("按Enter键退出...")
