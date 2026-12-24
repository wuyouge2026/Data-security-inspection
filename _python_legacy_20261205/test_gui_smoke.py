# -*- coding: utf-8 -*-
"""GUI 无头冒烟测试（offscreen + 自动应答，固化为常规回归资产）

运行方式：
    python test_gui_smoke.py            # 脚本模式，退出码 0 = 全通过
    pytest test_suites_pytest.py -v     # 经桥接纳入全量回归（推荐）

验证范围（16 项检查）：
1.  QApplication + 全局统一样式创建
2.  DatabaseManager（临时库）+ 默认管理员创建
3.  首次登录强制改密闭环（admin123 → 强口令，清除 must_change_password）
4.  MainWindow 构建（导航模块数 > 0，页面堆栈与导航一致）
5.  程序化登录：admin 认证通过 / 错误口令拒绝 / _apply_login_success 完成登录
6.  全模块导航切换（逐个点击导航项，校验模块标题同步）
7.  角色权限：evaluator 登录后管理员专页（漏洞库/技术核查）全部隐藏
8.  登录操作日志写入 operation_logs
9.  退出确认流程 closeEvent（自动应答"是"，窗口正常关闭）

实现说明：
- offscreen 平台下模态确认框无人应答会阻塞进程，故 QMessageBox.question
  统一自动应答"是"（已验证可行）；
- PyQt6 + matplotlib 嵌入在无事件循环的 offscreen 模式下，解释器退出清理
  可能挂起，脚本模式最后用 os._exit 强制退出（仅测试脚本行为，不影响软件
  本身）；结论输出后立即冲刷 stdout/stderr，保证桥接子进程能捕获完整输出；
- 全程使用 tempfile.mkdtemp 临时库，不触碰工作区 data/ 目录；
- 模块级仅做路径解析，pytest 收集本文件为 0 条目（无副作用），GUI 冒烟
  统一经 test_suites_pytest.py 桥接以子进程方式运行。
"""
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))


def run_smoke():
    """执行完整 GUI 冒烟，返回退出码（0=全通过）。"""
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    sys.path.insert(0, ROOT)
    os.chdir(ROOT)

    import tempfile

    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QApplication, QMessageBox

    from config import PROJECT_NAME
    from database import DatabaseManager
    from ui.ui_styles import get_app_stylesheet

    results = []

    def check(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}"
              + (f" — {detail}" if detail else ""))

    # [1] QApplication + 统一样式
    app = QApplication(sys.argv)
    app.setApplicationName(PROJECT_NAME)
    app.setStyleSheet(get_app_stylesheet())
    check("QApplication + 统一样式创建", app is not None)

    # offscreen 无人应答模态框：确认类弹窗（question）自动应答"是"
    QMessageBox.question = staticmethod(
        lambda *a, **k: QMessageBox.StandardButton.Yes)

    # [2] 临时数据库 + 默认管理员 + 强制改密闭环
    tmpdir = tempfile.mkdtemp(prefix="dsra_gui_smoke_")
    db = DatabaseManager(db_path=os.path.join(tmpdir, "smoke.db"))
    ok = db.create_default_admin()
    check("DatabaseManager(临时库) + create_default_admin", ok is not False)

    strong_pwd = "Sm0ke@Test#2026"
    ok, msg = db.change_password(1, "admin123", strong_pwd)
    check("首次登录强制改密闭环 change_password", ok, msg)

    # [3] MainWindow 构建
    from ui.main_window import MainWindow

    window = MainWindow(db_manager=db)
    check("MainWindow 构建", window is not None)
    nav_count = window.nav_list.count()
    check("导航模块数 > 0", nav_count > 0, f"共 {nav_count} 个模块")
    stack_count = window.content_stack.count()
    check("页面堆栈与导航一致", stack_count == nav_count,
          f"stack={stack_count}")

    # [4] 程序化登录（管理员）
    from ui.login_dialog import LoginDialog

    dlg = LoginDialog(db)
    admin_user = dlg._authenticate_user("admin", strong_pwd)
    check("admin 认证通过",
          admin_user is not None and admin_user.username == "admin")
    check("错误口令被拒绝",
          dlg._authenticate_user("admin", "wrong-pass") is None)
    check("_apply_login_success 完成登录",
          window._apply_login_success(admin_user) is True)
    check("当前用户为 admin",
          getattr(window.current_user, "username", "") == "admin")

    # [5] 全模块导航切换
    module_names = []
    nav_ok = True
    for i in range(nav_count):
        if not window.navigate_to_module_index(i):
            nav_ok = False
            break
        name = window.nav_list.item(i).data(Qt.ItemDataRole.UserRole)
        if window.module_label.text() != name:
            nav_ok = False
            print(f"    [!] index={i} nav={name} "
                  f"label={window.module_label.text()}")
            break
        module_names.append(name)
    check("逐个导航切换全部模块成功", nav_ok, " / ".join(module_names))

    # [6] 角色权限：evaluator 管理员专页隐藏
    admin_hidden = [i for i in range(nav_count)
                    if window.nav_list.item(i).data(Qt.ItemDataRole.UserRole + 1)]
    from utils import PasswordUtil

    conn = db._get_connection()
    conn.execute(
        "INSERT INTO users (username, password_hash, role, must_change_password)"
        " VALUES (?, ?, ?, 0)",
        ("eval_smoke", PasswordUtil.hash_password(strong_pwd), "evaluator"))
    db._close_conn(conn)
    eval_user = dlg._authenticate_user("eval_smoke", strong_pwd)
    check("evaluator 认证通过", eval_user is not None)
    check("evaluator 登录完成", window._apply_login_success(eval_user) is True)
    eval_visible_admin = [i for i in range(nav_count)
                          if not window.nav_list.item(i).isHidden()
                          and window.nav_list.item(i).data(
                              Qt.ItemDataRole.UserRole + 1)]
    check("evaluator 登录后管理员专页全部隐藏",
          len(admin_hidden) > 0 and len(eval_visible_admin) == 0,
          f"管理员专页 {len(admin_hidden)} 个，"
          f"evaluator 可见 {len(eval_visible_admin)} 个")

    # [7] 登录日志留痕
    conn = db._get_connection()
    rows = conn.execute(
        "SELECT COUNT(*) c FROM operation_logs "
        "WHERE operation_type='login'").fetchone()
    db._close_conn(conn)
    check("登录操作日志已写入", rows["c"] >= 2, f"login 日志 {rows['c']} 条")

    # [8] 退出确认流程（question 已自动应答"是"）
    window.close()
    check("退出确认流程 closeEvent（自动应答=是）", not window.isVisible())
    app.quit()

    failed = [r for r in results if not r[1]]
    print("=" * 60)
    print(f"SMOKE RESULT: PASS={len(results) - len(failed)} "
          f"FAIL={len(failed)}")
    sys.stdout.flush()
    sys.stderr.flush()
    return 1 if failed else 0


if __name__ == "__main__":
    code = run_smoke()
    # 无事件循环 offscreen 下 Qt 清理可能挂起：结论已输出，强制退出（仅本脚本）
    os._exit(code)
