"""
单机版数据安全风险评估软件 - 主程序入口
"""

import sys
import os
import logging
import traceback
from datetime import datetime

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
    # 整改 R11：时间戳改用 datetime（旧 os.popen('date') 跨 shell/locale 脆弱）
    # 整改 R17：同步写入应用日志
    with open(ERROR_LOG, 'a', encoding='utf-8') as f:
        f.write(f"\n[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
        traceback.print_exc(file=f)
    logging.getLogger("dsra").error(msg, exc_info=True)


def _global_excepthook(exc_type, exc_value, exc_tb):
    """整改 O16：全局未捕获异常钩子。

    PyQt6 默认在槽内未捕获异常时 abort 整个进程（数据丢失风险）；
    本钩子改为：记录 error.log/dsra.log + 友好提示，程序继续运行。
    """
    if exc_type is SystemExit or exc_type is KeyboardInterrupt:
        sys.__excepthook__(exc_type, exc_value, exc_tb)
        return
    try:
        with open(ERROR_LOG, 'a', encoding='utf-8') as f:
            f.write(f"\n[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] "
                    f"UNCAUGHT {exc_type.__name__}: {exc_value}\n")
            traceback.print_exception(exc_type, exc_value, exc_tb, file=f)
    except Exception:
        pass
    logging.getLogger("dsra").critical(
        "未捕获异常：%s: %s", exc_type.__name__, exc_value, exc_info=True)
    try:
        from PyQt6.QtWidgets import QApplication, QMessageBox
        if QApplication.instance() is not None:
            QMessageBox.critical(
                None, "程序异常",
                f"发生未捕获异常：\n{exc_type.__name__}: {exc_value}\n\n"
                "详情已记录到 error.log，程序将继续运行；"
                "建议保存工作内容后重启软件。")
    except Exception:
        pass


def _qt_message_handler(mode, context, message):
    """整改 O16：收集 Qt 内部警告/错误到应用日志"""
    logging.getLogger("dsra.qt").debug("Qt: %s", message)


def _acquire_single_instance(app):
    """整改 O19：单实例互斥（QSharedMemory；--multi 参数旁路）

    Returns:
        bool: True=获得实例权；False=已有实例在运行
    """
    if "--multi" in sys.argv:
        return True
    from PyQt6.QtCore import QSharedMemory
    shm = QSharedMemory("DSRA-single-instance-key-v1")
    if shm.create(1):  # 创建成功 = 首实例
        globals()["_DSRA_SHM"] = shm  # 保持引用防止提前释放
        return True
    return False

def main():
    """主函数"""
    # 整改 R17：尽早初始化应用日志（失败不影响启动）
    try:
        from utils import setup_logging
        from config import LOG_LEVEL
        setup_logging(LOG_LEVEL)
    except Exception:
        pass
    try:
        from PyQt6.QtWidgets import QApplication, QMessageBox
        from PyQt6.QtCore import Qt, QSharedMemory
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

        # 整改 O19：单实例互斥（--multi 旁路）
        if not _acquire_single_instance(app):
            QMessageBox.warning(None, "提示",
                                "数据安全风险评估软件已在运行中。\n"
                                "如需多实例，请使用 --multi 参数启动。")
            sys.exit(0)

        # 整改 O16：全局异常钩子 + Qt 消息收集（记录而非 abort）
        sys.excepthook = _global_excepthook
        from PyQt6.QtCore import qInstallMessageHandler
        qInstallMessageHandler(_qt_message_handler)

        # v2.1 设计系统：应用级统一样式与字体（各模块内联样式优先级更高，不受影响）
        app.setFont(QFont("Microsoft YaHei UI", 10))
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

    # 整改 R8：启动时按配置保留天数清理过期操作日志（失败不影响启动）
    try:
        db.cleanup_operation_logs()
    except Exception as e:
        log_error(f"[STEP 4.5] cleanup_operation_logs 失败: {e}")

    # 整改 O18：启动时自动备份（滚动保留，失败不影响启动）
    try:
        db.auto_backup_if_needed()
    except Exception as e:
        log_error(f"[STEP 4.6] auto_backup_if_needed 失败: {e}")

    try:
        # 整改 R10：单实例 DatabaseManager 注入，避免初始化/迁移双跑
        window = MainWindow(db_manager=db)
    except Exception as e:
        log_error(f"[STEP 5] MainWindow 创建失败: {e}")
        sys.exit(1)

    # 登录优先：先弹登录框（主窗口不显示），认证通过后才显示系统界面（菜单/导航）
    try:
        if not window._show_login(initial=True):
            sys.exit(0)  # 首登取消 → 直接退出，不进入未登录界面
    except SystemExit:
        raise
    except Exception as e:
        log_error(f"[STEP 5.5] 登录流程失败: {e}")
        sys.exit(1)

    try:
        window.show()
        window.raise_()
        window.activateWindow()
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
