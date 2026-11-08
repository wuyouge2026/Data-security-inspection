import sys
import os

# 启动时创建错误日志文件，方便排查崩溃问题
ERROR_LOG = os.path.join(os.path.dirname(__file__), 'error.log')

def log_error(msg):
    with open(ERROR_LOG, 'a', encoding='utf-8') as f:
        f.write(f'\n[{os.popen("date").read().strip()}] {msg}\n')
        import traceback
        traceback.print_exc(file=f)

def main():
    """主函数"""
    print('STEP 1: Importing modules...')
    try:
        from PyQt6.QtWidgets import QApplication
        from PyQt6.QtCore import Qt
        from config import PROJECT_NAME, VERSION
        from database import DatabaseManager
        from ui.main_window import MainWindow
        print('STEP 1: Modules imported successfully')
    except Exception as e:
        log_error(f"[STEP 1] 导入模块失败: {e}")
        print(f'Error in STEP 1: {e}')
        import traceback
        traceback.print_exc()
        sys.exit(1)

    print('STEP 2: Creating QApplication...')
    try:
        app = QApplication(sys.argv)
        app.setApplicationName(PROJECT_NAME)
        app.setApplicationVersion(VERSION)
        app.setOrganizationName("DataSecurity")
        print('STEP 2: QApplication created successfully')
    except Exception as e:
        log_error(f"[STEP 2] QApplication 创建失败: {e}")
        print(f'Error in STEP 2: {e}')
        sys.exit(1)

    print('STEP 3: Creating DatabaseManager...')
    try:
        db = DatabaseManager()
        print('STEP 3: DatabaseManager created successfully')
    except Exception as e:
        log_error(f"[STEP 3] DatabaseManager 创建失败: {e}")
        print(f'Error in STEP 3: {e}')
        sys.exit(1)

    print('STEP 4: Creating default admin...')
    try:
        db.create_default_admin()
        print('STEP 4: Default admin created successfully')
    except Exception as e:
        log_error(f"[STEP 4] create_default_admin 失败: {e}")
        print(f'Error in STEP 4: {e}')
        # 不退出，继续

    print('STEP 5: Creating MainWindow...')
    try:
        window = MainWindow()
        print('STEP 5: MainWindow created successfully')
    except Exception as e:
        log_error(f"[STEP 5] MainWindow 创建失败: {e}")
        print(f'Error in STEP 5: {e}')
        import traceback
        traceback.print_exc()
        sys.exit(1)

    print('STEP 6: Showing window...')
    try:
        window.show()
        print('STEP 6: Window shown successfully')
    except Exception as e:
        log_error(f"[STEP 6] window.show() 失败: {e}")
        print(f'Error in STEP 6: {e}')
        sys.exit(1)

    print('STEP 7: Starting event loop...')
    try:
        sys.exit(app.exec())
    except Exception as e:
        log_error(f"[STEP 7] app.exec() 崩溃: {e}")
        print(f'Error in STEP 7: {e}')
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()