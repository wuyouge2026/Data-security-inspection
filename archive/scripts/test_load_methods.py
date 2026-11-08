"""测试修复后的加载方法"""
import os
os.environ['PYTHONIOENCODING'] = 'utf-8'

from PyQt6.QtWidgets import QApplication
from database import DatabaseManager
from ui.main_window import MainWindow
from ui.login_dialog import LoginDialog
from models import User

# 创建应用
app = QApplication([])
app.setApplicationName("Test")

# 创建数据库
db = DatabaseManager()

# 创建测试用户
test_user = User(id=1, username='test', password_hash='test', role='admin')

# 创建 InterviewWidget 并测试加载
from ui.interview_widget import InterviewWidget

print("测试1: 创建 InterviewWidget...")
widget = InterviewWidget(db, test_user)
print("[OK] 创建成功")

print("\n测试2: 测试 _load_projects...")
try:
    widget._load_projects()
    print("[OK] _load_projects 执行成功")
except Exception as e:
    print(f"[ERROR] _load_projects 失败: {e}")

print("\n测试3: 测试 _load_major_categories...")
try:
    widget._load_major_categories()
    print("[OK] _load_major_categories 执行成功")
except Exception as e:
    print(f"[ERROR] _load_major_categories 失败: {e}")

print("\n所有测试完成!")
