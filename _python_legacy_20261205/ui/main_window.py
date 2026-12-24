# -*- coding: utf-8 -*-
"""
单机版数据安全风险评估软件 - 主窗口（统一样式版）
"""

import os
import sys
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QPushButton,
    QLabel, QStackedWidget, QListWidget, QListWidgetItem, QMessageBox,
    QMenuBar, QMenu, QToolBar, QStatusBar, QFileDialog, QApplication,
    QComboBox
)
from PyQt6.QtCore import Qt, pyqtSignal, QTimer, QEvent
from PyQt6.QtGui import QIcon, QAction, QFont
from config import WINDOW_TITLE, VERSION
from .login_dialog import LoginDialog
from .system_config_dialog import SystemConfigDialog
from .tools_workbench_widget import ToolsWorkbenchWidget
from .log_audit_dialog import LogAuditDialog
from .change_password_dialog import ChangePasswordDialog
from .basic_info_widget import BasicInfoWidget
from .interview_widget import InterviewWidget
from .risk_identification_widget import RiskIdentificationWidget
from .risk_analysis_widget import RiskAnalysisWidget
from .risk_disposal_widget import RiskDisposalWidget
from .report_generation_widget import ReportGenerationWidget
from .dashboard_widget import DashboardWidget
from .evidence_import_widget import EvidenceImportWidget
from .vuln_library_widget import VulnLibraryWidget
from . import ui_styles as styles


class MainWindow(QMainWindow):
    """主窗口类"""

    def __init__(self, db_manager=None):
        """初始化主窗口

        Args:
            db_manager: 可选外部注入的 DatabaseManager 单实例（整改 R10）；
                        不传时自行创建（兼容既有调用方与测试）
        """
        super().__init__()

        self.current_user = None
        self.current_project = None
        self.current_project_id = None

        # 数据库管理器（整改 R10：支持单实例注入，避免初始化/迁移双跑）
        if db_manager is not None:
            self.db = db_manager
        else:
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

        # 登录流程由 main.py 驱动（登录框优先，认证通过后才 show 主窗口）；
        # __init__ 不再自动弹登录框，避免对未显示父窗口执行模态循环。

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
        """创建左侧导航面板（v2.1 设计系统：品牌标识区 + 流程导航 + 底部用户卡片）"""
        nav_widget = QWidget()
        # 对齐 dsra-go Layout.vue：白色侧边栏 + 右侧 1px 分隔线
        nav_widget.setStyleSheet(
            f"background-color: {styles.COLORS['dark']}; "
            f"border-right: 1px solid {styles.COLORS['dark_border']};"
        )
        nav_widget.setFixedWidth(220)

        layout = QVBoxLayout()
        layout.setSpacing(0)
        layout.setContentsMargins(0, 0, 0, 0)

        # 品牌标识区域（Logo 方标 + 应用名 + 标准号）
        header = QWidget()
        header.setStyleSheet(f"background-color: {styles.COLORS['dark']};")
        header.setFixedHeight(72)
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(16, 0, 12, 0)
        header_layout.setSpacing(10)

        logo = QLabel("DS")
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo.setFixedSize(36, 36)
        logo.setStyleSheet(f"""
            QLabel {{
                background-color: {styles.COLORS['primary']};
                color: {styles.COLORS['white']};
                font-size: 14px;
                font-weight: bold;
                border-radius: 8px;
            }}
        """)
        header_layout.addWidget(logo)

        title_box = QVBoxLayout()
        title_box.setSpacing(1)
        title = QLabel("数据安全评估")
        title.setStyleSheet(f"color: {styles.COLORS['primary']}; font-size: 14px; font-weight: bold;")
        subtitle = QLabel("GB/T 45577-2025")
        subtitle.setStyleSheet(f"color: {styles.COLORS['sidebar_muted']}; font-size: 10px;")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header_layout.addLayout(title_box)
        layout.addWidget(header)

        # 流程分组标签
        section = QLabel("评估流程")
        section.setStyleSheet(f"""
            color: {styles.COLORS['sidebar_muted']};
            font-size: 10px;
            font-weight: bold;
            padding: 10px 17px 2px 17px;
        """)
        layout.addWidget(section)

        # 导航列表（P4：统一样式——圆角选中项 + 左侧指示条）
        self.nav_list = QListWidget()
        self.nav_list.setStyleSheet(styles.get_nav_stylesheet())
        self.nav_list.itemClicked.connect(self._on_nav_item_clicked)

        # 添加导航项（缺失补齐 A1/A2/A3/A4：仪表盘 / 证据导入 / 层次B / 漏洞库）
        # 元组第三位：admin_only（仅管理员可见，Go 版同口径）
        nav_items = [
            ("仪表盘", "仪表盘", False),
            ("基础信息配置", "基础信息配置", False),
            ("调研访谈", "调研访谈", False),
            ("风险识别", "风险识别", False),
            ("风险分析", "风险分析", False),
            ("风险处置", "风险处置", False),
            ("证据导入", "证据导入", False),
            ("漏洞库", "漏洞库与组件", True),
            ("技术核查", "技术核查", True),
            ("报告生成", "报告生成", False),
        ]
        self._admin_nav_items = []

        for icon_text, name, admin_only in nav_items:
            item = QListWidgetItem(icon_text)
            item.setData(Qt.ItemDataRole.UserRole, name)
            if admin_only:
                item.setData(Qt.ItemDataRole.UserRole + 1, True)
                self._admin_nav_items.append(item)
            self.nav_list.addItem(item)

        layout.addWidget(self.nav_list)

        # 底部用户卡片（头像 + 用户名/角色 + 退出）
        footer = QWidget()
        footer.setStyleSheet(f"background-color: {styles.COLORS['dark']}; border-top: 1px solid {styles.COLORS['dark_border']};")
        footer.setFixedHeight(58)
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(14, 0, 12, 0)
        footer_layout.setSpacing(8)

        self.avatar_label = QLabel("–")
        self.avatar_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.avatar_label.setFixedSize(30, 30)
        self.avatar_label.setStyleSheet(f"""
            QLabel {{
                background-color: {styles.COLORS['primary']};
                color: {styles.COLORS['white']};
                font-size: 13px;
                font-weight: bold;
                border-radius: 15px;
            }}
        """)
        footer_layout.addWidget(self.avatar_label)

        self.user_label = QLabel("未登录")
        self.user_label.setStyleSheet(f"color: {styles.COLORS['sidebar_text']}; font-size: 12px;")
        footer_layout.addWidget(self.user_label)
        footer_layout.addStretch()

        logout_btn = QPushButton("退出")
        logout_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        logout_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: transparent;
                color: {styles.COLORS['sidebar_muted']};
                border: 1px solid {styles.COLORS['dark_border']};
                padding: 5px 10px;
                border-radius: 6px;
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
        """创建顶部标题栏（v2.1：模块标题 + 流程步骤徽章 + 快捷操作）"""
        header = QWidget()
        header.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-bottom: 1px solid {styles.COLORS['border']};")
        header.setFixedHeight(56)

        layout = QHBoxLayout()
        layout.setContentsMargins(20, 0, 20, 0)
        layout.setSpacing(10)

        # 全局项目选择器（整改 O20，对齐 Go 顶栏体验）
        self.project_label = QLabel("当前项目:")
        layout.addWidget(self.project_label)
        self.global_project_combo = QComboBox()
        self.global_project_combo.setMinimumWidth(200)
        self.global_project_combo.setStyleSheet(styles.COMBO_STYLE)
        self.global_project_combo.currentIndexChanged.connect(self._on_global_project_changed)
        layout.addWidget(self.global_project_combo)

        new_project_btn = QPushButton("＋ 新建项目")
        new_project_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        new_project_btn.clicked.connect(self._on_global_new_project)
        layout.addWidget(new_project_btn)

        # 当前模块名称
        self.module_label = QLabel("基础信息配置")
        self.module_label.setFont(QFont("Microsoft YaHei", 14, QFont.Weight.Bold))
        self.module_label.setStyleSheet(f"color: {styles.COLORS['text_primary']}; font-size: 16px;")
        layout.addWidget(self.module_label)

        # 流程步骤徽章
        self.step_chip = QLabel("")
        self.step_chip.setStyleSheet(f"""
            color: {styles.COLORS['primary_pressed']};
            background-color: {styles.COLORS['primary_lighter']};
            border-radius: 10px;
            padding: 3px 10px;
            font-size: 11px;
            font-weight: bold;
        """)
        layout.addWidget(self.step_chip)

        layout.addStretch()

        # 快捷操作
        refresh_btn = QPushButton("刷新")
        refresh_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        refresh_btn.clicked.connect(self._refresh_current_module)
        layout.addWidget(refresh_btn)

        header.setLayout(layout)
        self._update_step_chip(0)
        self._load_global_projects()

        # 整改 O13：闲置自动锁屏（默认 15 分钟，任何输入重置）
        self.IDLE_TIMEOUT_MINUTES = 15
        self._idle_timer = QTimer(self)
        self._idle_timer.setInterval(self.IDLE_TIMEOUT_MINUTES * 60 * 1000)
        self._idle_timer.timeout.connect(self._on_idle_timeout)
        self._idle_timer.start()
        QApplication.instance().installEventFilter(self)
        return header

    def _load_global_projects(self):
        """O20：刷新全局项目选择器（保持当前选择）"""
        blocked = self.global_project_combo.blockSignals(True)
        try:
            self.global_project_combo.clear()
            self.global_project_combo.addItem("— 请选择项目 —", None)
            with self.db._conn_ctx() as conn:
                rows = conn.execute(
                    "SELECT id, name FROM projects ORDER BY id DESC").fetchall()
            for r in rows:
                self.global_project_combo.addItem(r["name"], r["id"])
        except Exception:
            pass
        finally:
            self.global_project_combo.blockSignals(blocked)
        if self.current_project_id:
            idx = self.global_project_combo.findData(self.current_project_id)
            if idx >= 0:
                self.global_project_combo.setCurrentIndex(idx)

    def _on_global_project_changed(self, index):
        """O20：全局切换项目 → 广播到所有已加载模块"""
        project_id = self.global_project_combo.currentData()
        self.current_project_id = project_id
        self._broadcast_current_project()
        if project_id:
            self.statusbar.showMessage("已切换评估项目（全局生效）")

    def _on_global_new_project(self):
        """O20：顶栏“＋新建项目” → 跳转基础信息页并触发新建"""
        self.navigate_to_module("基础信息配置")
        widget = self.content_stack.currentWidget()
        if hasattr(widget, "_new_project"):
            widget._new_project()

    def _on_idle_timeout(self):
        """整改 O13：闲置超时 → 自动锁定（回到登录页）"""
        if not self.current_user:
            return
        self.current_user = None
        self._update_user_chip()
        self.statusbar.showMessage(
            f"已闲置超过 {self.IDLE_TIMEOUT_MINUTES} 分钟，请重新登录")
        self._apply_role_permissions()
        self._show_login()

    def _reset_idle_timer(self):
        """O13：任何用户输入重置闲置计时器"""
        if hasattr(self, "_idle_timer"):
            self._idle_timer.start()

    def eventFilter(self, obj, event):
        """O13：应用级输入事件监听（鼠标/键盘重置闲置计时）"""
        if event.type() in (QEvent.Type.MouseMove, QEvent.Type.MouseButtonPress,
                            QEvent.Type.MouseButtonDblClick, QEvent.Type.KeyPress):
            self._reset_idle_timer()
        return super().eventFilter(obj, event)

    # 评估流程六步（缺失补齐 A4 后导航含仪表盘/扩展页，步骤徽章按名称映射）
    FLOW_MODULES = ["基础信息配置", "调研访谈", "风险识别", "风险分析", "风险处置", "报告生成"]

    def _update_step_chip(self, index):
        """按导航行号更新页头“评估流程 · 第 N 步”徽章（非流程页不显示）"""
        module_name = None
        if 0 <= index < self.nav_list.count():
            item = self.nav_list.item(index)
            if item:
                module_name = item.data(Qt.ItemDataRole.UserRole)
        self._update_step_chip_for_module(module_name)

    def _update_step_chip_for_module(self, module_name):
        """按模块名更新流程徽章"""
        if module_name in self.FLOW_MODULES:
            step = self.FLOW_MODULES.index(module_name) + 1
            self.step_chip.setText(
                f"评估流程 · 第 {step} 步 / 共 {len(self.FLOW_MODULES)} 步")
        else:
            self.step_chip.setText("")

    def _add_module_pages(self):
        """添加模块页面（整改 O3：仪表盘/基础信息立即创建，其余首次点击时惰性实例化）"""
        # 仪表盘 / 基础信息配置立即创建；其余模块首次点击导航时惰性实例化
        immediate = [("仪表盘", DashboardWidget), ("基础信息配置", BasicInfoWidget)]
        lazy = [
            ("调研访谈", InterviewWidget),
            ("风险识别", RiskIdentificationWidget),
            ("风险分析", RiskAnalysisWidget),
            ("风险处置", RiskDisposalWidget),
            ("证据导入", EvidenceImportWidget),
            ("漏洞库与组件", VulnLibraryWidget),
            ("技术核查", ToolsWorkbenchWidget),
            ("报告生成", ReportGenerationWidget),
        ]
        self._lazy_modules = dict(lazy)
        for name, WidgetClass in immediate:
            self._create_module_page(name, WidgetClass)
        for name in self._lazy_modules:
            placeholder = QWidget()
            placeholder.setProperty("dsra_placeholder", True)
            pl_layout = QVBoxLayout(placeholder)
            hint = QLabel(f"“{name}”模块将在首次进入时加载…")
            hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
            hint.setStyleSheet(f"color: {styles.COLORS['text_secondary']};")
            pl_layout.addWidget(hint)
            self.content_stack.addWidget(placeholder)

    def _create_module_page(self, name: str, WidgetClass):
        """创建真实模块页并替换占位页（保持 stack 索引稳定；O3）"""
        try:
            widget = WidgetClass(self.db, self.current_user, self)
            if WidgetClass is BasicInfoWidget and hasattr(widget, 'project_selected'):
                widget.project_selected.connect(self._on_basic_project_selected)
        except Exception as e:
            placeholder = QWidget()
            pl_layout = QVBoxLayout(placeholder)
            error_label = QLabel(f"<h2>{name}</h2><p>模块加载失败: {str(e)}</p>")
            error_label.setStyleSheet(
                f"color: {styles.COLORS['danger']}; padding: 20px;"
            )
            pl_layout.addWidget(error_label)
            widget = placeholder
        index = self._nav_index_by_name(name)
        old_widget = (self.content_stack.widget(index)
                      if index is not None else None)
        if old_widget is not None:
            # O3：替换占位页/重建（保持索引稳定）
            self.content_stack.removeWidget(old_widget)
            old_widget.deleteLater()
            self.content_stack.insertWidget(index, widget)
        else:
            self.content_stack.addWidget(widget)
        return widget

    def _nav_index_by_name(self, module_name: str):
        """按模块名取导航行号（= stack 索引）"""
        for i in range(self.nav_list.count()):
            if self.nav_list.item(i).data(Qt.ItemDataRole.UserRole) == module_name:
                return i
        return None

    def _init_menu(self):
        """初始化菜单栏（P4：样式由应用级 QSS 统一提供）"""
        menubar = self.menuBar()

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
                border-bottom: 1px solid {styles.COLORS['border']};
                spacing: 5px;
                padding: 5px;
            }}
            QToolButton {{
                background-color: transparent;
                padding: 7px 14px;
                border-radius: 6px;
            }}
            QToolButton:hover {{
                background-color: {styles.COLORS['hover_bg']};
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
        """初始化状态栏（P4：样式由应用级 QSS 统一提供）"""
        self.statusbar = QStatusBar()
        self.setStatusBar(self.statusbar)
        self.statusbar.showMessage("就绪")

    def _show_login(self, initial: bool = False) -> bool:
        """显示登录对话框（循环直到成功或取消）。

        Args:
            initial: True = 启动时的首登流程（主窗口未显示，登录框作为独立窗口；
                     取消则返回 False，由 main.py 退出程序）；
                     False = 登出/闲置锁定后的重登（主窗口已可见，取消则保持未登录）。

        Returns:
            bool: 是否已完成登录
        """
        while True:
            # initial 阶段主窗口不可见：登录框以独立窗口运行，避免“隐藏父窗模态”病理序列
            parent = None if initial or not self.isVisible() else self
            dialog = LoginDialog(self.db, parent)
            if not dialog.exec():
                if initial:
                    return False  # 首登取消：由 main.py 退出程序
                # 登出/锁屏后的取消：保持未登录状态，管理员功能不可见
                self.current_user = None
                self.statusbar.showMessage("未登录状态")
                self._update_user_chip()
                self._apply_role_permissions()
                return False
            if self._apply_login_success(dialog.get_logged_user()):
                return True
            # 未完成强制改密：重新进入登录框（initial 阶段主窗口仍未显示）

    def _apply_login_success(self, user) -> bool:
        """应用登录成功态（芯片/权限/强制改密门禁）。

        Returns:
            bool: True=登录完成；False=未完成强制改密，需重新登录
        """
        self.current_user = user
        user_name = getattr(user, 'username', '未知')
        self._update_user_chip()
        self.statusbar.showMessage(f"当前用户: {user_name}")

        # 更新所有模块的用户信息
        self._update_modules_user()
        self._apply_role_permissions()

        # 首次登录/存量密码强制改密门禁（P2 用户管理闭环）
        if getattr(user, 'must_change_password', False):
            parent = self if self.isVisible() else None
            pwd_dialog = ChangePasswordDialog(
                self.db, user, must_change=True, parent=parent
            )
            pwd_dialog.exec()
            if not getattr(pwd_dialog, 'success', False):
                # 未完成改密视为未登录
                self.current_user = None
                self._update_user_chip()
                self.statusbar.showMessage("未完成密码修改，请重新登录")
                self._apply_role_permissions()
                return False
            user.must_change_password = False
        return True

    def _update_modules_user(self):
        """更新所有模块的用户信息"""
        for i in range(self.content_stack.count()):
            widget = self.content_stack.widget(i)
            if hasattr(widget, 'current_user'):
                widget.current_user = self.current_user
            # 仪表盘等提供 set_current_user 的页面主动刷新（缺失补齐 A4）
            if hasattr(widget, 'set_current_user'):
                try:
                    widget.set_current_user(self.current_user)
                except Exception:
                    pass

    def _on_basic_project_selected(self, project_id):
        """基础信息模块选定项目后，同步到其他业务模块"""
        self.current_project_id = project_id
        self._broadcast_current_project()
        # O20：同步全局项目选择器
        self._load_global_projects()

    def _broadcast_current_project(self):
        """向所有模块广播当前项目"""
        for i in range(self.content_stack.count()):
            widget = self.content_stack.widget(i)
            if hasattr(widget, 'set_current_project'):
                widget.set_current_project(self.current_project_id)

    def _on_nav_item_clicked(self, item):
        """导航项点击事件（管理员页门禁：非管理员点击隐藏页忽略）"""
        is_admin = bool(self.current_user and getattr(self.current_user, 'role', '') == 'admin')
        if item.data(Qt.ItemDataRole.UserRole + 1) and not is_admin:
            QMessageBox.warning(self, "权限不足", "该页面仅管理员可用")
            return
        module_name = item.data(Qt.ItemDataRole.UserRole)
        index = self.nav_list.row(item)

        # 整改 O3：惰性模块首次进入时实例化真实页面
        if module_name in self._lazy_modules:
            current = self.content_stack.widget(index)
            if current is not None and current.property("dsra_placeholder"):
                self._create_module_page(module_name, self._lazy_modules[module_name])

        self.content_stack.setCurrentIndex(index)
        current_widget = self.content_stack.currentWidget()
        if hasattr(current_widget, 'set_current_project'):
            current_widget.set_current_project(self.current_project_id)
        self.module_label.setText(module_name)
        self._update_step_chip(index)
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
            self._load_global_projects()  # O20：项目增删后同步全局选择器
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
        # 管理员专用导航页（技术核查 / 漏洞库）对非管理员隐藏
        for item in getattr(self, '_admin_nav_items', []):
            try:
                item.setHidden(not is_admin)
            except RuntimeError:
                pass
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
            self._update_user_chip()
            self.statusbar.showMessage("未登录状态")
            self._apply_role_permissions()
            self._show_login()

    def _update_user_chip(self):
        """同步侧边栏用户卡片（头像首字符 + 用户名/角色）"""
        if self.current_user:
            user_name = getattr(self.current_user, 'username', '未知')
            user_role = getattr(self.current_user, 'role', '')
            self.user_label.setText(f"{user_name} ({user_role})")
            self.avatar_label.setText(user_name[:1].upper())
        else:
            self.user_label.setText("未登录")
            self.avatar_label.setText("–")

    def _show_about(self):
        """显示关于对话框（整改 O21：版本号取自 config 单一事实源）"""
        about_text = f"""
        <h2>单机版数据安全风险评估软件</h2>
        <p><b>版本:</b> {VERSION}</p>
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
            # 显式退出事件循环，避免残留隐藏窗口导致进程僵尸化
            QApplication.quit()
        else:
            event.ignore()
