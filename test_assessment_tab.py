"""测试访谈评估选项卡"""
import os
os.environ['PYTHONIOENCODING'] = 'utf-8'

from PyQt6.QtWidgets import QApplication
from database import DatabaseManager
from ui.interview_widget import InterviewWidget
from models import User

# 创建应用
app = QApplication([])
app.setApplicationName("Test")

# 创建数据库
db = DatabaseManager()

# 创建测试用户
test_user = User(id=1, username='test', password_hash='test', role='admin')

# 创建 InterviewWidget
print("创建 InterviewWidget...")
widget = InterviewWidget(db, test_user)
print("[OK] 创建成功")

# 检查组件是否存在
print("\n检查组件:")
print(f"project_combo 是否存在: {hasattr(widget, 'project_combo')}")
print(f"major_category_combo 是否存在: {hasattr(widget, 'major_category_combo')}")

if hasattr(widget, 'project_combo'):
    print(f"project_combo 项目数: {widget.project_combo.count()}")
    for i in range(widget.project_combo.count()):
        print(f"  项目 {i}: {widget.project_combo.itemText(i)}")

if hasattr(widget, 'major_category_combo'):
    print(f"major_category_combo 选项数: {widget.major_category_combo.count()}")
    for i in range(widget.major_category_combo.count()):
        print(f"  选项 {i}: {widget.major_category_combo.itemText(i)}")

print("\n测试完成!")
