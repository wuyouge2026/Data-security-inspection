"""带详细错误信息的启动脚本"""
import sys
import os

# 设置编码
os.environ['PYTHONIOENCODING'] = 'utf-8'

try:
    print("正在启动软件...")
    print(f"工作目录: {os.getcwd()}")
    print(f"Python 版本: {sys.version}")
    print()

    from PyQt6.QtWidgets import QApplication
    from PyQt6.QtCore import Qt
    from config import PROJECT_NAME, VERSION, WINDOW_TITLE
    from ui.main_window import MainWindow

    print("1. 创建应用...")
    app = QApplication(sys.argv)

    print("2. 设置应用信息...")
    app.setApplicationName(PROJECT_NAME)
    app.setApplicationVersion(VERSION)
    app.setOrganizationName("DataSecurity")

    print("3. 启用高DPI支持...")
    if hasattr(Qt.ApplicationAttribute, 'AA_EnableHighDpiScaling'):
        app.setAttribute(Qt.ApplicationAttribute.AA_EnableHighDpiScaling, True)
    if hasattr(Qt.ApplicationAttribute, 'AA_UseHighDpiPixmaps'):
        app.setAttribute(Qt.ApplicationAttribute.AA_UseHighDpiPixmaps, True)

    print("4. 初始化数据库...")
    from database import DatabaseManager
    db = DatabaseManager()

    print("5. 创建默认管理员账户...")
    db.create_default_admin()

    print("6. 创建主窗口...")
    window = MainWindow()

    print("7. 显示窗口...")
    window.show()

    print("软件启动成功!")
    print()

    sys.exit(app.exec())

except Exception as e:
    print(f"\n启动失败: {e}")
    import traceback
    traceback.print_exc()
    input("\n按回车键退出...")
    sys.exit(1)
