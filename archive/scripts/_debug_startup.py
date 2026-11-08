# -*- coding: utf-8 -*-
"""调试脚本：按步骤测试软件启动"""
import sys, os, traceback
sys.path.insert(0, '.')
ERROR_LOG = open('debug.log', 'w', encoding='utf-8')

def log(msg):
    print(msg)
    ERROR_LOG.write(msg + '\n')
    ERROR_LOG.flush()

def run_step(name, func):
    log(f'\n[STEP] {name}')
    try:
        result = func()
        log(f'  OK')
        return result
    except Exception as e:
        log(f'  ERROR: {e}')
        traceback.print_exc(file=ERROR_LOG)
        return None

# Step 1: PyQt6 import
def step1():
    from PyQt6.QtWidgets import QApplication
    return QApplication([])

# Step 2: Database
def step2():
    from database import DatabaseManager
    db = DatabaseManager()
    db.create_default_admin()
    return db

# Step 3: LoginDialog
def step3(db):
    from ui.login_dialog import LoginDialog
    dialog = LoginDialog(db)
    log('  LoginDialog created OK')

# Step 4: MainWindow
def step4(db):
    from ui.main_window import MainWindow
    window = MainWindow()
    log('  MainWindow created OK')
    window.close()  # 立即关闭，不真正显示
    return window

# Step 5: Show window
def step5(window):
    from PyQt6.QtWidgets import QApplication
    app = QApplication.instance()
    # 只做一次事件循环，不阻塞
    app.processEvents()
    log('  processEvents OK')

log('=== DSRAv2.0 启动调试 ===')

app = run_step('1. QApplication 创建', step1)
if app is None:
    log('FAILED at step 1 - cannot proceed')
    sys.exit(1)

db = run_step('2. DatabaseManager 初始化', step2)
if db is None:
    log('FAILED at step 2 - cannot proceed')
    sys.exit(1)

run_step('3. LoginDialog 创建', lambda: step3(db))
run_step('4. MainWindow 创建', lambda: step4(db))
run_step('5. 事件处理测试', step5)

log('\n=== 全部步骤测试完成 ===')
ERROR_LOG.close()
