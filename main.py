"""
单机版数据安全风险评估软件 - 主程序入口
"""

import sys
import os
import traceback

# PyInstaller 兼容路径解析
def get_base_dir():
    """获取程序运行目录（兼容 PyInstaller 打包）"""
    if getattr(sys, 'frozen', False):
        # PyInstaller 打包后运行
        return os.path.dirname(sys.executable)
    else:
        # 开发环境
        return os.path.dirname(os.path.abspath(__file__))

BASE_DIR = get_base_dir()
ERROR_LOG = os.path.join(BASE_DIR, 'error.log')

def log_error(msg):
    with open(ERROR_LOG, 'a', encoding='utf-8') as f:
        f.write(f"\n[{os.popen('date').read().strip()}] {msg}\n")
        traceback.print_exc(file=f)

def main():
    """主函数"""
    try:
        from PyQt6.QtWidgets import QApplication
        from PyQt6.QtCore import Qt
        from PyQt6.QtGui import QFont
        from config import PROJECT_NAME, VERSION
        from database import DatabaseManager
        from ui.main_window import MainWindow
        from ui.ui_styles import get_app_stylesheet
    except Exception as e:
        log_error(f"[STEP 1] 导入模块失败: {e}")
        sys.exit(1)

    try:
        app = QApplication(sys.argv)
        app.setApplicationName(PROJECT_NAME)
        app.setApplicationVersion(VERSION)
        app.setOrganizationName("DataSecurity")

        # P4 UI 优化：应用级统一样式与字体（各模块内联样式优先级更高，不受影响）
        app.setFont(QFont("Microsoft YaHei", 10))
        app.setStyleSheet(get_app_stylesheet())
    except Exception as e:
        log_error(f"[STEP 2] QApplication 创建失败: {e}")
        sys.exit(1)

    try:
        db = DatabaseManager()
    except Exception as e:
        log_error(f"[STEP 3] DatabaseManager 创建失败: {e}")
        sys.exit(1)

    try:
        db.create_default_admin()
    except Exception as e:
        log_error(f"[STEP 4] create_default_admin 失败: {e}")
        # 不退出，继续

    try:
        window = MainWindow()
    except Exception as e:
        log_error(f"[STEP 5] MainWindow 创建失败: {e}")
        sys.exit(1)

    try:
        window.show()
    except Exception as e:
        log_error(f"[STEP 6] window.show() 失败: {e}")
        sys.exit(1)

    try:
        sys.exit(app.exec())
    except Exception as e:
        log_error(f"[STEP 7] app.exec() 崩溃: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
