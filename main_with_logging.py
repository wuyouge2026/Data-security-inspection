"""带详细日志的主程序"""
import sys
import os
os.environ['PYTHONIOENCODING'] = 'utf-8'

from PyQt6.QtWidgets import QApplication

# 添加项目路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import PROJECT_NAME, VERSION, WINDOW_TITLE
from database import DatabaseManager
from utils import PasswordUtil
from ui.main_window import MainWindow

print("=" * 60)
print("正在启动软件...")
print("=" * 60)
print("工作目录:", os.getcwd())
print("Python 版本:", sys.version)
print()

# 创建应用
print("1. 创建应用...")
app = QApplication(sys.argv)
print("   [OK] 应用创建成功")

# 设置应用信息
print("2. 设置应用信息...")
app.setApplicationName(PROJECT_NAME)
app.setApplicationVersion(VERSION)
app.setOrganizationName("WorkBuddy")
print("   [OK] 应用信息设置成功")

# PyQt6 高DPI支持已自动启用，无需手动设置
print("3. 高DPI支持...")
print("   [OK] PyQt6 自动启用")

# 初始化数据库
print("4. 初始化数据库...")
db = DatabaseManager()
print("   [OK] 数据库初始化完成")

# 检查管理员密码
print("5. 检查管理员密码...")
admin_password = os.environ.get('DSRA_ADMIN_PASSWORD')
if admin_password:
    print(f"   [INFO] 管理员密码已从环境变量读取")
    if not PasswordUtil.is_strong_password(admin_password):
        print("   [WARNING] 管理员密码强度不足,请使用更强的密码")
else:
    print("   [WARNING] 管理员密码未设置环境变量,使用默认密码")

# 创建默认管理员账户
print("6. 创建默认管理员账户...")
db.create_default_admin()
print("   [OK] 默认管理员账户创建完成")

# 创建主窗口
print("7. 创建主窗口...")
try:
    window = MainWindow()
    print("   [OK] 主窗口创建成功")
except Exception as e:
    print(f"   [ERROR] 主窗口创建失败: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# 显示窗口
print("8. 显示窗口...")
window.show()
print("   [OK] 窗口已显示")

print()
print("=" * 60)
print("软件启动成功!")
print("=" * 60)
print()
print("[提示] 查看控制台输出以了解运行状态")
print()

# 运行应用
sys.exit(app.exec())
