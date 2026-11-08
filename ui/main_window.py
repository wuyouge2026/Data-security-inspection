# -*- coding: utf-8 -*-
"""
单机版数据安全风险评估软件 - 主窗口（统一样式版）
"""

import os
import sys
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QPushButton,
    QLabel, QStackedWidget, QListWidget, QListWidgetItem, QMessageBox,
    QMenuBar, QMenu, QToolBar, QStatusBar, QFileDialog, QFrame
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QIcon, QAction, QFont
from config import WINDOW_TITLE
from .login_dialog import LoginDialog
from .system_config_dialog import SystemConfigDialog
from .log_audit_dialog import LogAuditDialog
from .change_password_dialog import ChangePasswordDialog
from .basic_info_widget import BasicInfoWidget
from .interview_widget import InterviewWidget
from .risk_identification_widget import RiskIdentificationWidget
from .risk_analysis_widget import RiskAnalysisWidget
from .risk_disposal_widget import RiskDisposalWidget
from .report_generation_widget import ReportGenerationWidget
from . import ui_styles as styles


class MainWindow(QMainWindow):
    """主窗口类"""

    def __init__(self):
        """初始化主窗口"""
        super().__init__()

        self.current_user = None
        self.current_project = None
        self.current_project_id = None

        # 初始化数据库管理器
        from database import DatabaseManager
        self.db = DatabaseManager()

        # 设置窗口
        self.setWindowTitle(WINDOW_TITLE)
        self.setMinimumSize(1200, 800)
        self.resize(1280, 900)

        # 初始化UI
        self._init_ui()
        self._init_menu()
        self._init_toolbar()
        self._init_statusbar()

        # 显示登录对话框
        self._show_login()

    def _init_ui(self):
        """初始化用户界面"""
        # 创建中央部件
        central_widget = QWidget()
        central_widget.setStyleSheet(f"background-color: {styles.COLORS['bg']};")
        self.setCentralWidget(central_widget)

        # 创建主布局
        main_layout = QHBoxLayout(central_widget)
        main_layout.setSpacing(0)
        main_layout.setContentsMargins(0, 0, 0, 0)

        # 创建左侧导航面板
        nav_widget = self._create_nav_panel()
        main_layout.addWidget(nav_widget)

        # 创建内容区域
        content_widget = self._create_content_area()
        main_layout.addWidget(content_widget, 1)

    def _create_nav_panel(self):
        """创建左侧导航面板"""
        nav_widget = QWidget()
        nav_widget.setStyleSheet(f"background-color: {styles.COLORS['dark']};")
        nav_widget.setFixedWidth(200)

        layout = QVBoxLayout()
        layout.setSpacing(0)
        layout.setContentsMargins(0, 0, 0, 0)

        # Logo/标题区域
        header = QWidget()
        header.setStyleSheet(f"background-color: {styles.COLORS['dark']}; padding: 15px;")
        header.setFixedHeight(60)
        header_layout = QVBoxLayout(header)
        header_layout.setContentsMargins(15, 0, 15, 0)
        
        title = QLabel("数据安全")
        title.setFont(QFont("Microsoft YaHei", 14, QFont.Weight.Bold))
        title.setStyleSheet(f"color: {styles.COLORS['white']}; border: none;")
        
        subtitle = QLabel("风险评估系统")
        subtitle.setFont(QFont("Microsoft YaHei", 10))
        subtitle.setStyleSheet(f"color: {styles.COLORS['gray_light']}; border: none;")
        
        header_layout.addWidget(title)
        header_layout.addWidget(subtitle)
        layout.addWidget(header)

        # 分隔线
        line = QFrame()
        line.setFrameShape(QFrame.Shape.HLine)
        line.setStyleSheet(f"background-color: {styles.COLORS['dark_light']};")
        layout.addWidget(line)

        # 导航列表
        self.nav_list = QListWidget()
        self.nav_list.setStyleSheet(f"""
            QListWidget {{
                background-color: {styles.COLORS['dark']};
                border: none;
                padding-top: 10px;
            }}
            QListWidget::item {{
                padding: 12px 20px;
                color: {styles.COLORS['text_light']};
                border: none;
                font-size: 13px;
            }}
            QListWidget::item:hover {{
                background-color: {styles.COLORS['dark_light']};
            }}
            QListWidget::item:selected {{
                background-color: {styles.COLORS['primary']};
                color: {styles.COLORS['white']};
            }}
        """)
        self.nav_list.itemClicked.connect(self._on_nav_item_clicked)

        # 添加导航项
        nav_items = [
            ("1. 基础信息配置", "基础信息配置"),
            ("2. 调研访谈", "调研访谈"),
            ("3. 风险识别", "风险识别"),
            ("4. 风险分析", "风险分析"),
            ("5. 风险处置", "风险处置"),
            ("6. 报告生成", "报告生成"),
        ]

        for icon_text, name in nav_items:
            item = QListWidgetItem(icon_text)
            item.setData(Qt.ItemDataRole.UserRole, name)
            self.nav_list.addItem(item)

        layout.addWidget(self.nav_list)

        # 底部用户信息
        footer = QWidget()
        footer.setStyleSheet(f"background-color: {styles.COLORS['dark']}; padding: 10px; border-top: 1px solid {styles.COLORS['dark_light']};")
        footer.setFixedHeight(50)
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(15, 0, 15, 0)
        
        self.user_label = QLabel("未登录")
        self.user_label.setStyleSheet(f"color: {styles.COLORS['gray_light']}; font-size: 12px;")
        footer_layout.addWidget(self.user_label)
        footer_layout.addStretch()
        
        logout_btn = QPushButton("退出")
        logout_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: transparent;
                color: {styles.COLORS['gray_light']};
                border: 1px solid {styles.COLORS['dark_light']};
                padding: 5px 10px;
                border-radius: 3px;
                font-size: 11px;
            }}
            QPushButton:hover {{
                background-color: {styles.COLORS['danger']};
                color: {styles.COLORS['white']};
                border-color: {styles.COLORS['danger']};
            }}
        """)
        logout_btn.clicked.connect(self._logout)
        footer_layout.addWidget(logout_btn)
        
        layout.addWidget(footer)

        nav_widget.setLayout(layout)
        return nav_widget

    def _create_content_area(self):
        """创建内容区域"""
        content_widget = QWidget()
        content_widget.setStyleSheet(f"background-color: {styles.COLORS['bg']};")

        layout = QVBoxLayout()
        layout.setSpacing(0)
        layout.setContentsMargins(0, 0, 0, 0)

        # 顶部标题栏
        header = self._create_header()
        layout.addWidget(header)

        # 内容堆叠区域
        self.content_stack = QStackedWidget()
        self.content_stack.setStyleSheet(f"""
            QStackedWidget {{
                background-color: {styles.COLORS['bg']};
            }}
        """)

        # 添加模块页面
        self._add_module_pages()

        layout.addWidget(self.content_stack)

        content_widget.setLayout(layout)
        return content_widget

    def _create_header(self):
        """创建顶部标题栏"""
        header = QWidget()
        header.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-bottom: 1px solid {styles.COLORS['gray_light']};")
        header.setFixedHeight(50)

        layout = QHBoxLayout()
        layout.setContentsMargins(20, 0, 20, 0)

        # 当前模块名称
        self.module_label = QLabel("基础信息配置")
        self.module_label.setFont(QFont("Microsoft YaHei", 14, QFont.Weight.Bold))
        self.module_label.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        layout.addWidget(self.module_label)

        layout.addStretch()

        # 快捷操作
        refresh_btn = QPushButton("刷新")
        refresh_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        refresh_btn.clicked.connect(self._refresh_current_module)
        layout.addWidget(refresh_btn)

        header.setLayout(layout)
        return header

    def _add_module_pages(self):
        """添加模块页面"""
        modules = [
            ("基础信息配置", BasicInfoWidget),
            ("调研访谈", InterviewWidget),
            ("风险识别", RiskIdentificationWidget),
            ("风险分析", RiskAnalysisWidget),
            ("风险处置", RiskDisposalWidget),
            ("报告生成", ReportGenerationWidget),
        ]

        for name, WidgetClass in modules:
            try:
                widget = WidgetClass(self.db, self.current_user, self)
                if WidgetClass is BasicInfoWidget and hasattr(widget, 'project_selected'):
                    widget.project_selected.connect(self._on_basic_project_selected)
                self.content_stack.addWidget(widget)
            except Exception as e:
                # 创建占位页面
                placeholder = QWidget()
                pl_layout = QVBoxLayout(placeholder)
                error_label = QLabel(f"<h2>{name}</h2><p>模块加载失败: {str(e)}</p>")
                error_label.setStyleSheet("color: #e74c3c; padding: 20px;")
                pl_layout.addWidget(error_label)
                self.content_stack.addWidget(placeholder)

    def _init_menu(self):
        """初始化菜单栏"""
        menubar = self.menuBar()
        menubar.setStyleSheet(f"""
            QMenuBar {{
                background-color: {styles.COLORS['white']};
                color: {styles.COLORS['text_primary']};
            }}
            QMenuBar::item:selected {{
                background-color: {styles.COLORS['light']};
            }}
            QMenu {{
                background-color: {styles.COLORS['white']};
                border: 1px solid {styles.COLORS['gray_light']};
            }}
            QMenu::item:selected {{
                background-color: {styles.COLORS['primary']};
                color: {styles.COLORS['white']};
            }}
        """)

        # 系统菜单
        system_menu = menubar.addMenu("系统(S)")

        action_change_pwd = QAction("修改密码", self)
        action_change_pwd.triggered.connect(self._change_password)
        system_menu.addAction(action_change_pwd)

        system_menu.addSeparator()

        action_config = QAction("系统配置", self)
        action_config.triggered.connect(self._show_system_config)
        system_menu.addAction(action_config)

        action_logs = QAction("日志审计", self)
        action_logs.triggered.connect(self._show_log_audit)
        system_menu.addAction(action_logs)

        system_menu.addSeparator()

        action_backup = QAction("数据备份", self)
        action_backup.triggered.connect(self._backup_data)
        system_menu.addAction(action_backup)

        action_restore = QAction("数据恢复", self)
        action_restore.triggered.connect(self._restore_data)
        system_menu.addAction(action_restore)

        system_menu.addSeparator()

        action_exit = QAction("退出", self)
        action_exit.triggered.connect(self.close)
        system_menu.addAction(action_exit)

        # 管理员专用菜单项（evaluator / 未登录时隐藏）
        self._admin_actions = [action_config, action_logs, action_backup, action_restore]
        # 登录用户可用菜单项（未登录时隐藏）
        self._self_actions = [action_change_pwd]
        self._apply_role_permissions()

        # 帮助菜单
        help_menu = menubar.addMenu("帮助(H)")

        action_about = QAction("关于", self)
        action_about.triggered.connect(self._show_about)
        help_menu.addAction(action_about)

    def _init_toolbar(self):
        """初始化工具栏"""
        toolbar = QToolBar("主工具栏")
        toolbar.setMovable(False)
        toolbar.setStyleSheet(f"""
            QToolBar {{
                background-color: {styles.COLORS['white']};
                border-bottom: 1px solid {styles.COLORS['gray_light']};
                spacing: 5px;
                padding: 5px;
            }}
            QToolButton {{
                background-color: transparent;
                padding: 8px 15px;
                border-radius: 4px;
            }}
            QToolButton:hover {{
                background-color: {styles.COLORS['light']};
            }}
        """)
        self.addToolBar(toolbar)

        # 保存
        action_save = QAction("保存", self)
        action_save.setToolTip("保存当前数据")
        action_save.triggered.connect(self._save_current)
        toolbar.addAction(action_save)

        toolbar.addSeparator()

        # 刷新
        action_refresh = QAction("刷新", self)
        action_refresh.setToolTip("刷新当前模块")
        action_refresh.triggered.connect(self._refresh_current_module)
        toolbar.addAction(action_refresh)

    def _init_statusbar(self):
        """初始化状态栏"""
        self.statusbar = QStatusBar()
        self.statusbar.setStyleSheet(f"""
            QStatusBar {{
                background-color: {styles.COLORS['white']};
                color: {styles.COLORS['text_secondary']};
                border-top: 1px solid {styles.COLORS['gray_light']};
            }}
        """)
        self.setStatusBar(self.statusbar)
        self.statusbar.showMessage("就绪")

    def _show_login(self):
        """显示登录对话框"""
        dialog = LoginDialog(self.db, self)
        if dialog.exec():
            self.current_user = dialog.get_logged_user()
            user_name = getattr(self.current_user, 'username', '未知')
            user_role = getattr(self.current_user, 'role', '')
            self.user_label.setText(f"{user_name} ({user_role})")
            self.statusbar.showMessage(f"当前用户: {user_name}")
            
            # 更新所有模块的用户信息
            self._update_modules_user()
            self._apply_role_permissions()

            # 首次登录/存量密码强制改密门禁（P2 用户管理闭环）
            if getattr(self.current_user, 'must_change_password', False):
                pwd_dialog = ChangePasswordDialog(
                    self.db, self.current_user, must_change=True, parent=self
                )
                pwd_dialog.exec()
                if not getattr(pwd_dialog, 'success', False):
                    # 未完成改密视为未登录，重新进入登录流程
                    self.current_user = None
                    self.user_label.setText("未登录")
                    self.statusbar.showMessage("未完成密码修改，请重新登录")
                    self._apply_role_permissions()
                    self._show_login()
                    return
                # 同步内存中的用户标记
                self.current_user.must_change_password = False
        else:
            # 用户取消登录，不关闭主窗口，直接进入软件（视为未登录，管理员功能不可见）
            self.current_user = None
            self.statusbar.showMessage("未登录状态")
            self.user_label.setText("未登录")
            self._apply_role_permissions()

    def _update_modules_user(self):
        """更新所有模块的用户信息"""
        for i in range(self.content_stack.count()):
            widget = self.content_stack.widget(i)
            if hasattr(widget, 'current_user'):
                widget.current_user = self.current_user

    def _on_basic_project_selected(self, project_id):
        """基础信息模块选定项目后，同步到其他业务模块"""
        self.current_project_id = project_id
        self._broadcast_current_project()

    def _broadcast_current_project(self):
        """向所有模块广播当前项目"""
        for i in range(self.content_stack.count()):
            widget = self.content_stack.widget(i)
            if hasattr(widget, 'set_current_project'):
                widget.set_current_project(self.current_project_id)

    def _on_nav_item_clicked(self, item):
        """导航项点击事件"""
        module_name = item.data(Qt.ItemDataRole.UserRole)
        index = self.nav_list.row(item)
        self.content_stack.setCurrentIndex(index)
        current_widget = self.content_stack.currentWidget()
        if hasattr(current_widget, 'set_current_project'):
            current_widget.set_current_project(self.current_project_id)
        self.module_label.setText(module_name)
        self.statusbar.showMessage(f"当前模块: {module_name}")

    def navigate_to_module(self, module_name: str):
        """按模块名切换页面"""
        for index in range(self.nav_list.count()):
            item = self.nav_list.item(index)
            if item.data(Qt.ItemDataRole.UserRole) == module_name:
                self.nav_list.setCurrentRow(index)
                self._on_nav_item_clicked(item)
                return True
        return False

    def navigate_to_module_index(self, index: int):
        """按模块索引切换页面"""
        if index < 0 or index >= self.nav_list.count():
            return False
        item = self.nav_list.item(index)
        self.nav_list.setCurrentRow(index)
        self._on_nav_item_clicked(item)
        return True

    def _show_system_config(self):
        """显示系统配置对话框"""
        if self.current_user is None or getattr(self.current_user, 'role', '') != 'admin':
            QMessageBox.warning(self, "权限不足", "只有管理员才能进行系统配置")
            return

        dialog = SystemConfigDialog(self.db, self.current_user, self)
        dialog.exec()

    def _backup_data(self):
        """备份数据"""
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "备份数据库",
            "",
            "数据库备份文件 (*.dbbak);;所有文件 (*.*)"
        )

        if file_path:
            try:
                if not file_path.endswith('.dbbak'):
                    file_path += '.dbbak'

                self.db.backup_database(file_path)
                self._log_operation('backup', f'备份数据库: {file_path}')
                QMessageBox.information(self, "备份成功", f"数据库已成功备份到:\n{file_path}")
                self.statusbar.showMessage(f"数据库已备份到: {file_path}")
            except Exception as e:
                QMessageBox.critical(self, "备份失败", f"备份失败:\n{str(e)}")

    def _restore_data(self):
        """恢复数据"""
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "选择备份文件",
            "",
            "数据库备份文件 (*.dbbak);;所有文件 (*.*)"
        )

        if file_path:
            reply = QMessageBox.question(
                self,
                "确认恢复",
                "恢复数据库将覆盖当前数据，是否继续？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )

            if reply == QMessageBox.StandardButton.Yes:
                try:
                    self.db.restore_database(file_path)
                    self._log_operation('restore', f'恢复数据库: {file_path}')
                    # 恢复后界面各模块仍持有旧数据，提示重启以加载恢复后的数据
                    restart_reply = QMessageBox.question(
                        self,
                        "恢复成功",
                        "数据库已成功恢复。\n需要重启程序以加载恢复后的数据，是否立即重启？",
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                    )
                    if restart_reply == QMessageBox.StandardButton.Yes:
                        self._restart_application()
                    else:
                        self.statusbar.showMessage("数据库已恢复，请尽快重启程序以刷新界面数据")
                except Exception as e:
                    QMessageBox.critical(self, "恢复失败", f"恢复失败:\n{str(e)}")

    def _save_current(self):
        """保存当前模块"""
        current_widget = self.content_stack.currentWidget()
        if hasattr(current_widget, 'save_basic_info') or hasattr(current_widget, 'save'):
            try:
                if hasattr(current_widget, 'save_basic_info'):
                    current_widget.save_basic_info()
                elif hasattr(current_widget, 'save'):
                    current_widget.save()
                self.statusbar.showMessage("保存成功")
            except Exception as e:
                QMessageBox.warning(self, "保存失败", str(e))
        else:
            QMessageBox.information(self, "提示", "当前模块不支持保存操作")

    def _refresh_current_module(self):
        """刷新当前模块"""
        current_widget = self.content_stack.currentWidget()
        if hasattr(current_widget, '_load_projects'):
            current_widget._load_projects()
            if hasattr(current_widget, 'set_current_project'):
                current_widget.set_current_project(self.current_project_id)
        elif hasattr(current_widget, 'refresh'):
            current_widget.refresh()
        self.statusbar.showMessage("已刷新")

    def _log_operation(self, operation_type, content, result='success'):
        """写操作日志（静默失败，不影响主流程）"""
        try:
            uid = getattr(self.current_user, 'id', None) if self.current_user else None
            if uid:
                self.db.log_operation(uid, operation_type, 'system', content, result)
        except Exception:
            pass

    def _apply_role_permissions(self):
        """按当前用户角色控制系统菜单可见性

        管理员专用功能（系统配置/日志审计/备份/恢复）对
        evaluator 及未登录用户隐藏；退出/关于对所有用户可用。
        """
        is_admin = bool(
            self.current_user
            and getattr(self.current_user, 'role', '') == 'admin'
        )
        for action in getattr(self, '_admin_actions', []):
            action.setVisible(is_admin)
        is_logged = bool(
            self.current_user
            and getattr(self.current_user, 'id', None)
        )
        for action in getattr(self, '_self_actions', []):
            action.setVisible(is_logged)

    def _change_password(self):
        """当前用户自助修改密码"""
        if not self.current_user:
            QMessageBox.information(self, "提示", "请先登录。")
            return
        try:
            dialog = ChangePasswordDialog(
                self.db, self.current_user, must_change=False, parent=self
            )
            dialog.exec()
        except Exception as e:
            QMessageBox.critical(self, "错误", f"打开修改密码失败: {str(e)}")

    def _show_log_audit(self):
        """打开日志审计对话框（仅管理员）"""
        try:
            dialog = LogAuditDialog(self.db, self.current_user, self)
            dialog.exec()
        except Exception as e:
            QMessageBox.critical(self, "错误", f"打开日志审计失败: {str(e)}")

    def _restart_application(self):
        """重启程序（数据恢复后重新加载数据）"""
        try:
            from PyQt6.QtCore import QProcess
            if getattr(sys, 'frozen', False):
                # PyInstaller 打包环境：直接重启 exe
                QProcess.startDetached(sys.executable, [])
            else:
                # 开发环境：用同一 Python 解释器重启 main.py
                base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                QProcess.startDetached(sys.executable, [os.path.join(base_dir, 'main.py')])
            self.close()
        except Exception as e:
            QMessageBox.critical(self, "重启失败", f"自动重启失败，请手动重启程序。\n{str(e)}")

    def _logout(self):
        """退出登录"""
        reply = QMessageBox.question(
            self,
            "确认退出",
            "确定要退出当前用户吗？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            # 登出后立即失去当前用户身份与对应权限
            self.current_user = None
            self.user_label.setText("未登录")
            self.statusbar.showMessage("未登录状态")
            self._apply_role_permissions()
            self._show_login()

    def _show_about(self):
        """显示关于对话框"""
        about_text = f"""
        <h2>单机版数据安全风险评估软件</h2>
        <p><b>版本:</b> 1.1.0</p>
        <p><b>基于标准:</b> GB/T45577-2025</p>
        <hr>
        <p>本软件为企业、第三方机构、监管部门提供轻量化数据安全风险评估工具。</p>
        <p>支持基础信息配置、调研访谈、风险识别、风险分析、风险处置、报告生成等全流程功能。</p>
        """

        QMessageBox.about(self, "关于软件", about_text)

    def closeEvent(self, event):
        """关闭事件"""
        reply = QMessageBox.question(
            self,
            "确认退出",
            "确定要退出系统吗？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            event.accept()
        else:
            event.ignore()
