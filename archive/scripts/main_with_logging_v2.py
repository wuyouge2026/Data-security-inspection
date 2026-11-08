"""带详细日志的主程序 - 强制刷新输出"""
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

def log(msg):
    """输出日志并强制刷新"""
    print(msg)
    sys.stdout.flush()

log("=" * 60)
log("正在启动软件...")
log("=" * 60)
log("工作目录: " + os.getcwd())
log("Python 版本: " + sys.version)
log("")

# 创建应用
log("1. 创建应用...")
app = QApplication(sys.argv)
log("   [OK] 应用创建成功")

# 设置应用信息
log("2. 设置应用信息...")
app.setApplicationName(PROJECT_NAME)
app.setApplicationVersion(VERSION)
app.setOrganizationName("WorkBuddy")
log("   [OK] 应用信息设置成功")

# PyQt6 高DPI支持已自动启用，无需手动设置
log("3. 高DPI支持...")
log("   [OK] PyQt6 自动启用")

# 初始化数据库
log("4. 初始化数据库...")
db = DatabaseManager()
# 数据库初始化已在 DatabaseManager 构造函数中完成
log("   [OK] 数据库初始化完成")

# 检查管理员密码
log("5. 检查管理员密码...")
admin_password = os.environ.get('DSRA_ADMIN_PASSWORD')
if admin_password:
    log(f"   [INFO] 管理员密码已从环境变量读取")
    if not PasswordUtil.is_strong_password(admin_password):
        log("   [WARNING] 管理员密码强度不足,请使用更强的密码")
else:
    log("   [WARNING] 管理员密码未设置环境变量,使用默认密码")

# 创建默认管理员账户
log("6. 创建默认管理员账户...")
db.create_default_admin()
log("   [OK] 默认管理员账户创建完成")

# 创建主窗口
log("7. 创建主窗口...")
try:
    window = MainWindow()
    log("   [OK] 主窗口创建成功")
except Exception as e:
    log(f"   [ERROR] 主窗口创建失败: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# 显示窗口
log("8. 显示窗口...")
window.show()
log("   [OK] 窗口已显示")

log("")
log("=" * 60)
log("软件启动成功!")
log("=" * 60)
log("")
log("[提示] 查看控制台输出以了解运行状态")
log("")

# 运行应用
sys.exit(app.exec())
