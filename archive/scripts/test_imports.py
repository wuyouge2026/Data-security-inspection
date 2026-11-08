"""测试软件导入是否有问题"""
import sys
import traceback
import os
os.environ['PYTHONIOENCODING'] = 'utf-8'

print("开始测试导入...")
print(f"Python 版本: {sys.version}")
print(f"Python 路径: {sys.executable}")
print()

try:
    print("1. 导入 PyQt6...")
    from PyQt6.QtWidgets import QApplication
    print("[OK] PyQt6 导入成功")
except Exception as e:
    print(f"[ERROR] PyQt6 导入失败: {e}")
    traceback.print_exc()
    sys.exit(1)

try:
    print("\n2. 导入 config...")
    from config import PROJECT_NAME, VERSION, WINDOW_TITLE
    print("[OK] config 导入成功")
except Exception as e:
    print(f"[ERROR] config 导入失败: {e}")
    traceback.print_exc()
    sys.exit(1)

try:
    print("\n3. 导入 utils...")
    from utils import ErrorUtil, PasswordUtil, EncryptionUtil
    print("[OK] utils 导入成功")
except Exception as e:
    print(f"[ERROR] utils 导入失败: {e}")
    traceback.print_exc()
    sys.exit(1)

try:
    print("\n4. 导入 database...")
    from database import DatabaseManager
    print("[OK] database 导入成功")
except Exception as e:
    print(f"[ERROR] database 导入失败: {e}")
    traceback.print_exc()
    sys.exit(1)

try:
    print("\n5. 导入 main_window...")
    from ui.main_window import MainWindow
    print("[OK] main_window 导入成功")
except Exception as e:
    print(f"[ERROR] main_window 导入失败: {e}")
    traceback.print_exc()
    sys.exit(1)

print("\n所有导入测试通过!")
