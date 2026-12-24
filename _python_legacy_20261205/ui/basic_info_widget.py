# -*- coding: utf-8 -*-
"""
单机版数据安全风险评估软件 - 基础信息配置模块（优化版）
改进页面布局，使其更清晰易用
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QFormLayout, QDateEdit, QComboBox, QTextEdit, QPushButton,
    QTableWidget, QTableWidgetItem, QHeaderView, QMessageBox,
    QDialog, QDialogButtonBox, QGroupBox, QScrollArea,
    QFrame, QGridLayout, QSpacerItem, QSizePolicy, QCheckBox,
    QStackedWidget, QAbstractItemView
)
from PyQt6.QtCore import Qt, QDate, pyqtSignal
from PyQt6.QtGui import QFont
import logging

logger = logging.getLogger("dsra.ui.basic_info")
from . import ui_styles as styles


class TeamMemberDialog(QDialog):
    """团队成员编辑对话框"""
    
    def __init__(self, parent=None, member_data=None):
        super().__init__(parent)
        self.setWindowTitle("编辑团队成员")
        self.setMinimumWidth(450)
        self.member_data = member_data or {}
        self._init_ui()
    
    def _init_ui(self):
        layout = QVBoxLayout()
        layout.setSpacing(15)
        
        # 姓名
        name_layout = QHBoxLayout()
        name_layout.addWidget(QLabel("姓名 *"))
        self.name_edit = QLineEdit()
        self.name_edit.setText(self.member_data.get('name', ''))
        self.name_edit.setPlaceholderText("请输入成员姓名")
        name_layout.addWidget(self.name_edit)
        layout.addLayout(name_layout)
        
        # 部门和职务
        row2_layout = QHBoxLayout()
        dept_layout = QVBoxLayout()
        dept_layout.addWidget(QLabel("部门"))
        self.department_edit = QLineEdit()
        self.department_edit.setText(self.member_data.get('department', ''))
        self.department_edit.setPlaceholderText("所在部门")
        dept_layout.addWidget(self.department_edit)
        row2_layout.addLayout(dept_layout)
        
        pos_layout = QVBoxLayout()
        pos_layout.addWidget(QLabel("职务"))
        self.position_edit = QLineEdit()
        self.position_edit.setText(self.member_data.get('position', ''))
        self.position_edit.setPlaceholderText("担任职务")
        pos_layout.addWidget(self.position_edit)
        row2_layout.addLayout(pos_layout)
        layout.addLayout(row2_layout)
        
        # 角色
        role_layout = QHBoxLayout()
        role_layout.addWidget(QLabel("角色"))
        self.role_combo = QComboBox()
        self.role_combo.addItems(["组员", "组长", "副组长", "审核人", "顾问"])
        role = self.member_data.get('role', '组员')
        if role in ["组员", "组长", "副组长", "审核人", "顾问"]:
            self.role_combo.setCurrentText(role)
        role_layout.addWidget(self.role_combo)
        layout.addLayout(role_layout)
        
        # 任务分工
        task_layout = QVBoxLayout()
        task_layout.addWidget(QLabel("任务分工"))
        self.task_edit = QTextEdit()
        self.task_edit.setText(self.member_data.get('task_allocation', ''))
        self.task_edit.setPlaceholderText("描述该成员在评估工作中的具体职责...")
        self.task_edit.setMaximumHeight(100)
        task_layout.addWidget(self.task_edit)
        layout.addLayout(task_layout)
        
        # 按钮
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        ok_btn = QPushButton("确定")
        ok_btn.setDefault(True)
        ok_btn.clicked.connect(self._on_ok)
        cancel_btn = QPushButton("取消")
        cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(ok_btn)
        btn_layout.addWidget(cancel_btn)
        layout.addLayout(btn_layout)
        
        self.setLayout(layout)
    
    def _on_ok(self):
        if not self.name_edit.text().strip():
            QMessageBox.warning(self, "提示", "请输入成员姓名")
            return
        self.accept()
    
    def get_member_data(self):
        return {
            'name': self.name_edit.text().strip(),
            'department': self.department_edit.text().strip(),
            'position': self.position_edit.text().strip(),
            'role': self.role_combo.currentText(),
            'task_allocation': self.task_edit.toPlainText().strip()
        }


class BasicInfoWidget(QWidget):
    project_selected = pyqtSignal(object)
    """基础信息配置组件（优化版）"""

    def __init__(self, db_manager, current_user, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None
        self._init_ui()

    def _init_ui(self):
        """初始化用户界面"""
        main_layout = QVBoxLayout()
        main_layout.setSpacing(0)
        main_layout.setContentsMargins(0, 0, 0, 0)
        
        # 顶部标题栏
        header = self._create_header()
        main_layout.addWidget(header)
        
        # 主体内容区域
        content = self._create_content_area()
        main_layout.addWidget(content)
        
        self.setLayout(main_layout)
        self._load_projects()

    def _create_header(self):
        """创建顶部工具条（P4 UI 优化：去除与主窗口重复的深色标题，仅保留项目切换与新建入口）"""
        header_widget = QWidget()
        header_widget.setStyleSheet(
            f"background-color: {styles.COLORS['white']}; "
            f"border-bottom: 1px solid {styles.COLORS['border']};"
        )
        header_widget.setFixedHeight(56)
        
        layout = QHBoxLayout()
        layout.setContentsMargins(20, 8, 20, 8)
        
        proj_label = QLabel("当前项目:")
        proj_label.setStyleSheet(f"color: {styles.COLORS['text_secondary']};")
        layout.addWidget(proj_label)
        
        self.project_combo = QComboBox()
        self.project_combo.setMinimumWidth(280)
        self.project_combo.currentIndexChanged.connect(self._on_project_changed)
        layout.addWidget(self.project_combo)
        
        layout.addStretch()
        
        new_btn = QPushButton("＋ 新建项目")
        new_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        new_btn.clicked.connect(self._on_new_project)
        layout.addWidget(new_btn)
        
        header_widget.setLayout(layout)
        return header_widget

    def _create_content_area(self):
        """创建主体内容区域"""
        content_widget = QWidget()
        
        layout = QHBoxLayout()
        layout.setSpacing(0)
        layout.setContentsMargins(0, 0, 0, 0)
        
        # 左侧导航
        nav_widget = self._create_nav_panel()
        layout.addWidget(nav_widget)
        
        # 右侧表单区域
        form_widget = self._create_form_area()
        layout.addWidget(form_widget, 1)
        
        content_widget.setLayout(layout)
        return content_widget

    def _create_nav_panel(self):
        """创建左侧页内导航面板（P4 UI 优化：浅色页签风格，与主窗口深色导航区分层次）"""
        nav_widget = QWidget()
        nav_widget.setStyleSheet(
            f"background-color: {styles.COLORS['white']}; "
            f"border-right: 1px solid {styles.COLORS['border']};"
        )
        nav_widget.setFixedWidth(180)
        
        layout = QVBoxLayout()
        layout.setSpacing(4)
        layout.setContentsMargins(10, 12, 10, 0)
        
        nav_items = [
            ("项目信息", "project"),
            ("单位信息", "organization"),
            ("评估团队", "team"),
            ("评估参数", "parameters"),
        ]
        
        self.nav_buttons = {}
        for text, key in nav_items:
            btn = QPushButton(text)
            btn.setCheckable(True)
            btn.setChecked(key == "project")
            btn.setStyleSheet(f"""
                QPushButton {{
                    text-align: left;
                    padding: 10px 14px;
                    border: none;
                    border-radius: 6px;
                    background-color: transparent;
                    color: {styles.COLORS['text_secondary']};
                    font-size: 13px;
                }}
                QPushButton:hover {{
                    background-color: {styles.COLORS['hover_bg']};
                    color: {styles.COLORS['primary']};
                }}
                QPushButton:checked {{
                    background-color: {styles.COLORS['hover_bg']};
                    color: {styles.COLORS['primary']};
                    font-weight: bold;
                    border-left: 3px solid {styles.COLORS['primary']};
                }}
            """)
            btn.clicked.connect(lambda checked, k=key: self._on_nav_clicked(k))
            self.nav_buttons[key] = btn
            layout.addWidget(btn)
        
        layout.addStretch()
        
        nav_widget.setLayout(layout)
        return nav_widget

    def _create_form_area(self):
        """创建表单区域"""
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        # P4：滚动条样式由应用级 QSS 统一提供（细款 8px）
        scroll.setStyleSheet(f"QScrollArea {{ border: none; background-color: {styles.COLORS['bg']}; }}")
        
        self.form_container = QWidget()
        self.form_layout = QVBoxLayout()
        self.form_layout.setSpacing(20)
        self.form_layout.setContentsMargins(30, 30, 30, 30)
        
        self.stacked_widget = QStackedWidget()
        
        # 页面1: 项目信息
        self.stacked_widget.addWidget(self._create_project_page())
        
        # 页面2: 单位信息
        self.stacked_widget.addWidget(self._create_organization_page())
        
        # 页面3: 评估团队
        self.stacked_widget.addWidget(self._create_team_page())
        
        # 页面4: 评估参数
        self.stacked_widget.addWidget(self._create_parameters_page())
        
        self.form_layout.addWidget(self.stacked_widget)
        
        # 底部操作栏
        action_bar = self._create_action_bar()
        self.form_layout.addWidget(action_bar)
        
        self.form_layout.addStretch()
        self.form_container.setLayout(self.form_layout)
        
        scroll.setWidget(self.form_container)
        return scroll

    def _create_page_container(self, title):
        """创建页面容器"""
        page = QWidget()
        page.setStyleSheet(
            f"background-color: {styles.COLORS['white']}; "
            f"border: 1px solid {styles.COLORS['border']}; "
            f"border-radius: 8px;"
        )
        
        layout = QVBoxLayout()
        layout.setSpacing(15)
        layout.setContentsMargins(20, 20, 20, 20)
        
        header = QLabel(title)
        header.setFont(QFont("Microsoft YaHei", 14, QFont.Weight.Bold))
        header.setStyleSheet(
            f"color: {styles.COLORS['text_primary']}; font-size: 16px; "
            f"border-bottom: 2px solid {styles.COLORS['primary']}; padding-bottom: 10px;"
        )
        layout.addWidget(header)
        
        return page, layout

    def _create_project_page(self):
        """创建项目信息页面"""
        page, layout = self._create_page_container("1. 项目基本信息")
        
        overview_group = QGroupBox("当前项目情况列表")
        overview_group.setStyleSheet(styles.GROUP_STYLE)
        overview_layout = QVBoxLayout()
        overview_layout.setSpacing(10)

        overview_hint = QLabel("显示当前软件内已保存的项目，点击任意行可直接切换到该项目。")
        overview_hint.setStyleSheet(
            f"color: {styles.COLORS['text_secondary']}; font-size: 12px;"
        )
        overview_layout.addWidget(overview_hint)

        self.project_list_table = QTableWidget()
        self.project_list_table.setColumnCount(6)
        self.project_list_table.setHorizontalHeaderLabels(["ID", "项目名称", "评估单位", "开始日期", "状态", "操作"])
        self.project_list_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.project_list_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.project_list_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.project_list_table.setAlternatingRowColors(True)
        self.project_list_table.setMinimumHeight(220)
        self.project_list_table.verticalHeader().setVisible(False)
        self.project_list_table.setStyleSheet(styles.TABLE_STYLE)
        self.project_list_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.project_list_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.project_list_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.project_list_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.project_list_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.project_list_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.project_list_table.itemSelectionChanged.connect(self._on_project_table_changed)
        overview_layout.addWidget(self.project_list_table)

        overview_group.setLayout(overview_layout)
        layout.addWidget(overview_group)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setHorizontalSpacing(20)
        form.setVerticalSpacing(12)
        
        self.project_name_edit = QLineEdit()
        self.project_name_edit.setPlaceholderText("输入本次评估项目的名称")
        self.project_name_edit.setMinimumHeight(36)
        self._style_line_edit(self.project_name_edit)
        form.addRow("项目名称 *:", self.project_name_edit)
        
        date_layout = QHBoxLayout()
        date_layout.setSpacing(10)
        self.start_date_edit = QDateEdit()
        self.start_date_edit.setCalendarPopup(True)
        self.start_date_edit.setDate(QDate.currentDate())
        self.start_date_edit.setMinimumHeight(36)
        date_layout.addWidget(QLabel("开始:"))
        date_layout.addWidget(self.start_date_edit)
        
        self.end_date_edit = QDateEdit()
        self.end_date_edit.setCalendarPopup(True)
        self.end_date_edit.setDate(QDate.currentDate().addMonths(1))
        self.end_date_edit.setMinimumHeight(36)
        date_layout.addWidget(QLabel("结束:"))
        date_layout.addWidget(self.end_date_edit)
        form.addRow("评估周期:", date_layout)
        
        layout.addLayout(form)
        
        hint = QLabel("* 为必填项")
        hint.setStyleSheet(
            f"color: {styles.COLORS['danger']}; font-size: 12px;"
        )
        layout.addWidget(hint)
        
        layout.addStretch()
        page.setLayout(layout)
        return page

    def _create_organization_page(self):
        """创建单位信息页面"""
        page, layout = self._create_page_container("2. 被评估单位信息")
        
        # 基本信息组
        basic_group, basic_form = self._create_form_group("基本信息")
        
        self.org_name_edit = QLineEdit()
        self.org_name_edit.setPlaceholderText("输入被评估单位全称")
        self._style_line_edit(self.org_name_edit)
        basic_form.addRow("单位名称 *:", self.org_name_edit)
        
        self.org_code_edit = QLineEdit()
        self.org_code_edit.setPlaceholderText("18位统一社会信用代码")
        self._style_line_edit(self.org_code_edit)
        basic_form.addRow("信用代码:", self.org_code_edit)
        
        self.org_type_combo = QComboBox()
        self.org_type_combo.addItems(["请选择", "党政机关", "事业单位", "国有企业", "民营企业", "外资企业", "社会团体", "其他"])
        self._style_combo(self.org_type_combo)
        basic_form.addRow("单位类型:", self.org_type_combo)
        
        self.industry_edit = QLineEdit()
        self.industry_edit.setPlaceholderText("如：金融、医疗、教育等")
        self._style_line_edit(self.industry_edit)
        basic_form.addRow("所属行业:", self.industry_edit)
        
        layout.addWidget(basic_group)
        
        # 联系信息组
        contact_group, contact_form = self._create_form_group("联系信息")
        
        self.org_address_edit = QLineEdit()
        self.org_address_edit.setPlaceholderText("详细办公地址")
        self._style_line_edit(self.org_address_edit)
        contact_form.addRow("办公地址:", self.org_address_edit)
        
        contact_row = QHBoxLayout()
        self.contact_person_edit = QLineEdit()
        self.contact_person_edit.setPlaceholderText("联系人")
        self._style_line_edit(self.contact_person_edit)
        contact_row.addWidget(self.contact_person_edit)
        
        self.contact_phone_edit = QLineEdit()
        self.contact_phone_edit.setPlaceholderText("电话")
        self._style_line_edit(self.contact_phone_edit)
        contact_row.addWidget(self.contact_phone_edit)
        contact_form.addRow("联系人/电话:", contact_row)
        
        layout.addWidget(contact_group)
        
        # 负责人组
        officer_group, officer_form = self._create_form_group("负责人信息")
        
        self.data_security_officer_edit = QLineEdit()
        self.data_security_officer_edit.setPlaceholderText("数据安全负责人")
        self._style_line_edit(self.data_security_officer_edit)
        officer_form.addRow("数据安全负责人:", self.data_security_officer_edit)
        
        self.personal_info_officer_edit = QLineEdit()
        self.personal_info_officer_edit.setPlaceholderText("个人信息保护负责人")
        self._style_line_edit(self.personal_info_officer_edit)
        officer_form.addRow("个人信息负责人:", self.personal_info_officer_edit)
        
        layout.addWidget(officer_group)
        
        # 附加信息组
        extra_group, extra_form = self._create_form_group("附加信息")
        
        self.operating_region_edit = QLineEdit()
        self.operating_region_edit.setPlaceholderText("如：北京市、全国等")
        self._style_line_edit(self.operating_region_edit)
        extra_form.addRow("业务运营地区:", self.operating_region_edit)
        
        self.foreign_capital_combo = QComboBox()
        self.foreign_capital_combo.addItems(["否", "是-已上市", "是-计划上市", "VIE架构"])
        self._style_combo(self.foreign_capital_combo)
        extra_form.addRow("境外上市情况:", self.foreign_capital_combo)
        
        layout.addWidget(extra_group)
        layout.addStretch()
        
        page.setLayout(layout)
        return page

    def _create_form_group(self, title):
        """创建表单分组"""
        group = QGroupBox(title)
        group.setStyleSheet(styles.GROUP_STYLE)
        
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setHorizontalSpacing(15)
        form.setVerticalSpacing(10)
        
        group.setLayout(form)
        return group, form

    def _create_team_page(self):
        """创建评估团队页面"""
        page, layout = self._create_page_container("3. 评估团队配置")
        
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        
        add_btn = QPushButton("+ 添加成员")
        add_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        add_btn.clicked.connect(self._add_team_member)
        btn_layout.addWidget(add_btn)
        
        edit_btn = QPushButton("编辑")
        edit_btn.clicked.connect(self._edit_team_member)
        btn_layout.addWidget(edit_btn)
        
        del_btn = QPushButton("删除")
        del_btn.setStyleSheet(styles.BUTTON_DANGER_STYLE)
        del_btn.clicked.connect(self._delete_team_member)
        btn_layout.addWidget(del_btn)
        
        layout.addLayout(btn_layout)
        
        self.team_table = QTableWidget()
        self.team_table.setColumnCount(5)
        self.team_table.setHorizontalHeaderLabels(["姓名", "部门", "职务", "角色", "任务分工"])
        self.team_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.team_table.setAlternatingRowColors(True)
        self.team_table.setStyleSheet(styles.TABLE_STYLE)
        self.team_table.horizontalHeader().setStretchLastSection(True)
        self.team_table.setMinimumHeight(200)
        layout.addWidget(self.team_table)
        
        note = QLabel("角色: 组长-负责协调 | 组员-负责评估 | 副组长-协助组长 | 审核人-质量审核")
        note.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        layout.addWidget(note)
        
        layout.addStretch()
        page.setLayout(layout)
        return page

    def _create_parameters_page(self):
        """创建评估参数页面"""
        page, layout = self._create_page_container("4. 评估参数配置")

        # ---- 适用情形判定（GB/T 45577-2025 5.4 / 6.5）----
        scenario_group = QGroupBox("评估类型与适用情形（5.4）")
        scenario_group.setStyleSheet(styles.GROUP_STYLE)
        scenario_layout = QVBoxLayout()
        scenario_layout.setSpacing(8)

        type_row = QHBoxLayout()
        type_label = QLabel("评估类型:")
        type_label.setStyleSheet(f"font-weight: bold; color: {styles.COLORS['text_primary']};")
        self.assessment_type_combo = QComboBox()
        self.assessment_type_combo.addItems(["自评估", "第三方评估", "检查评估"])
        self.assessment_type_combo.setStyleSheet(styles.COMBO_STYLE)
        self.assessment_type_combo.setMinimumWidth(160)
        type_row.addWidget(type_label)
        type_row.addWidget(self.assessment_type_combo)
        type_row.addStretch()
        scenario_layout.addLayout(type_row)

        check_row = QHBoxLayout()
        self.important_data_check = QCheckBox("涉及重要数据")
        self.core_data_check = QCheckBox("涉及核心数据")
        self.personal_info_check = QCheckBox("处理 100 万人以上个人信息")
        self.data_exit_check = QCheckBox("涉及数据出境")
        for cb in (self.important_data_check, self.core_data_check,
                   self.personal_info_check, self.data_exit_check):
            cb.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 13px;")
            check_row.addWidget(cb)
        check_row.addStretch()
        scenario_layout.addLayout(check_row)

        scenario_hint = QLabel(
            "提示：勾选重要/核心数据、100 万人以上个人信息或数据出境后，依据 5.4 应每年开展评估；"
            "风险分析与评价为必选步骤；涉及出境未按要求评估的将直接判定存在安全风险。"
        )
        scenario_hint.setWordWrap(True)
        scenario_hint.setStyleSheet(
            f"color: {styles.COLORS['text_secondary']}; font-size: 12px;"
        )
        scenario_layout.addWidget(scenario_hint)
        scenario_group.setLayout(scenario_layout)
        layout.addWidget(scenario_group)

        scope_label = QLabel("评估范围说明:")
        scope_label.setStyleSheet(
            f"font-weight: bold; color: {styles.COLORS['text_primary']};"
        )
        layout.addWidget(scope_label)
        
        self.assessment_scope_edit = QTextEdit()
        self.assessment_scope_edit.setPlaceholderText(
            "请详细描述本次评估的范围，包括：\n\n"
            "- 涉及的数据类型（个人信息、重要数据、一般数据等）\n"
            "- 涉及的业务系统（客户管理系统、交易系统等）\n"
            "- 涉及的数据处理活动（收集、存储、使用、提供等）\n"
            "- 涉及的地理范围（仅限境内、包含境外等）"
        )
        self.assessment_scope_edit.setMinimumHeight(200)
        self.assessment_scope_edit.setStyleSheet(styles.TEXT_EDIT_STYLE)
        layout.addWidget(self.assessment_scope_edit)
        
        plan_btn_row = QHBoxLayout()
        self.plan_btn = QPushButton("生成评估方案（Word）")
        self.plan_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.plan_btn.clicked.connect(self._generate_assessment_plan)
        plan_btn_row.addWidget(self.plan_btn)
        plan_btn_row.addStretch()
        layout.addLayout(plan_btn_row)

        save_hint = QLabel("点击底部「保存配置」按钮保存所有信息")
        save_hint.setStyleSheet(
            f"color: {styles.COLORS['info']}; font-size: 12px; padding: 10px; "
            f"background-color: {styles.COLORS['info_light']}; border-radius: 6px;"
        )
        layout.addWidget(save_hint)
        
        layout.addStretch()
        page.setLayout(layout)
        return page

    def _create_action_bar(self):
        """创建底部操作栏"""
        bar = QWidget()
        bar.setStyleSheet(styles.ACTION_BAR_STYLE)
        bar.setFixedHeight(70)
        
        layout = QHBoxLayout()
        layout.setContentsMargins(0, 0, 0, 0)
        
        self.status_label = QLabel("请填写项目基本信息")
        self.status_label.setStyleSheet(
            f"color: {styles.COLORS['text_secondary']}; font-size: 12px;"
        )
        layout.addWidget(self.status_label)
        
        layout.addStretch()
        
        save_btn = QPushButton("保存配置")
        save_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        save_btn.clicked.connect(self.save_basic_info)
        layout.addWidget(save_btn)

        goto_interview_btn = QPushButton("进入调研访谈")
        goto_interview_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        goto_interview_btn.clicked.connect(self._goto_interview_module)
        layout.addWidget(goto_interview_btn)
        
        clear_btn = QPushButton("清空表单")
        clear_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        clear_btn.clicked.connect(self._clear_form)
        layout.addWidget(clear_btn)
        
        bar.setLayout(layout)
        return bar

    def _style_line_edit(self, widget):
        """应用输入框样式"""
        widget.setMinimumHeight(36)
        widget.setStyleSheet(styles.LINE_EDIT_STYLE)

    def _style_combo(self, widget):
        """应用下拉框样式"""
        widget.setMinimumHeight(36)
        widget.setStyleSheet(styles.COMBO_STYLE)

    def _generate_assessment_plan(self):
        """生成《数据安全风险评估工作方案》Word 文档（GB/T 45577-2025 6.4/6.5）"""
        if not self.project_name_edit.text().strip():
            QMessageBox.warning(self, "提示", "请先填写项目名称")
            self._on_nav_clicked("project")
            return

        file_path, _ = QFileDialog.getSaveFileName(
            self, "保存评估方案",
            f"数据安全风险评估工作方案_{self.project_name_edit.text().strip()}.docx",
            "Word 文档 (*.docx)"
        )
        if not file_path:
            return

        try:
            from docx import Document
            from docx.shared import Pt

            doc = Document()
            style = doc.styles['Normal']
            style.font.name = 'Microsoft YaHei'
            style.font.size = Pt(12)

            title = doc.add_heading('数据安全风险评估工作方案', level=0)
            title.alignment = 1

            doc.add_heading('一、评估概述', level=1)
            doc.add_paragraph(
                f"评估类型：{self.assessment_type_combo.currentText()}。"
                "本方案依据 GB/T 45577-2025《数据安全技术 数据安全风险评估方法》编制，"
                "围绕数据和数据处理活动，从数据安全管理、数据处理活动安全、数据安全技术、"
                "个人信息保护四个方面开展风险识别，并视情形开展风险分析与评价。"
            )
            doc.add_paragraph(
                "评估目标：明确被评估方数据种类、规模、分布与数据处理活动基本情况；"
                "发现可能影响国家安全、公共利益或者个人、组织合法权益的数据安全问题和风险；"
                "提出整改建议，提升数据安全防护能力。"
            )
            doc.add_paragraph(
                "评估依据：《中华人民共和国网络安全法》《中华人民共和国数据安全法》"
                "《中华人民共和国个人信息保护法》、《数据安全风险评估管理办法》、"
                "GB/T 45577-2025、GB/T 43697-2024 等法律法规与国家标准。"
            )

            doc.add_heading('二、评估对象和范围', level=1)
            period_text = (
                f"评估对象：{self.org_name_edit.text().strip() or '（待填写）'}。"
                f"评估周期：{self.start_date_edit.date().toString('yyyy-MM-dd')} "
                f"至 {self.end_date_edit.date().toString('yyyy-MM-dd')}。"
            )
            doc.add_paragraph(period_text)
            doc.add_paragraph(
                self.assessment_scope_edit.toPlainText().strip() or "评估范围详见评估范围说明。"
            )
            flags = []
            if self.important_data_check.isChecked():
                flags.append("涉及重要数据")
            if self.core_data_check.isChecked():
                flags.append("涉及核心数据")
            if self.personal_info_check.isChecked():
                flags.append("处理 100 万人以上个人信息")
            if self.data_exit_check.isChecked():
                flags.append("涉及数据出境")
            doc.add_paragraph(
                "适用情形判定：" + ("、".join(flags) if flags else "未勾选特殊适用情形")
                + "。命中 5.4 情形的，应每年开展评估，风险分析与评价为必选步骤。"
            )

            doc.add_heading('三、评估内容和方法', level=1)
            doc.add_paragraph(
                "评估内容：a) 数据安全管理（制度、组织机构、分类分级、人员安全、合作外包、"
                "安全威胁和应急、开发运维、云数据安全）；b) 数据处理活动安全（收集、存储、传输、"
                "使用和加工、提供、公开、删除及其他）；c) 数据安全技术（网络安全防护、身份鉴别与"
                "访问控制、监测预警、数据脱敏、数据防泄露、数据接口安全、数据备份恢复、安全审计）；"
                "d) 个人信息保护（处理基本原则、告知、同意、处理、敏感个人信息、主体权利、安全义务、"
                "投诉举报、大型网络平台义务）。"
            )
            doc.add_paragraph(
                "评估手段：人员访谈、文档查验、安全核查、技术测试。风险评价采用 GB/T 45577-2025"
                "表 4 定性矩阵（危害程度 5 级 × 发生可能性 3 级 → 重大/高/中/低/轻微安全风险）。"
            )

            doc.add_heading('四、评估人员', level=1)
            doc.add_paragraph(
                f"评估组长：{self.data_security_officer_edit.text().strip() or '（数据安全负责人担任）'}；"
                f"数据安全负责人：{self.data_security_officer_edit.text().strip() or '（待填写）'}；"
                f"个人信息保护负责人：{self.personal_info_officer_edit.text().strip() or '（待填写）'}。"
            )
            if self.team_table.rowCount() > 0:
                table = doc.add_table(rows=1, cols=5)
                table.style = 'Table Grid'
                hdr = table.rows[0].cells
                for c, text in enumerate(['姓名', '部门', '职务', '角色', '任务分工']):
                    hdr[c].text = text
                for row in range(self.team_table.rowCount()):
                    cells = table.add_row().cells
                    for c in range(5):
                        item = self.team_table.item(row, c)
                        cells[c].text = item.text() if item else ''
            doc.add_paragraph(
                "评估团队由业务、安全、法务、合规、运维、研发等相关部门人员组成，"
                "全体成员应签署保密协议；评估中获取的信息仅用于评估目的。"
            )

            doc.add_heading('五、实施计划', level=1)
            doc.add_paragraph(
                f"评估准备与信息调研：{self.start_date_edit.date().toString('yyyy-MM-dd')} 起；"
                f"风险识别：中期开展；风险分析与评价：中期后开展；"
                f"评估总结与报告编制：{self.end_date_edit.date().toString('yyyy-MM-dd')} 前完成。"
            )

            doc.add_heading('六、工作要求', level=1)
            doc.add_paragraph(
                "严格依照评估内容及标准规范开展评估，规范评估行为；按尽量不影响被评估方正常"
                "工作的原则制定应急保障和风险规避措施；明确告知评估可能产生的风险；严守工作纪律"
                "和保密要求。开展技术测试前明确测试方案并向被测方明示风险，双方就测试方案达成共识。"
            )

            doc.save(file_path)
            self.status_label.setText("评估方案已生成")
            QMessageBox.information(self, "成功", f"评估方案已生成：\n{file_path}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"生成评估方案失败：{str(e)}")

    def _goto_interview_module(self):
        """进入调研访谈模块"""
        project_id = self.current_project_id or self.project_combo.currentData()
        if not project_id:
            QMessageBox.warning(self, "提示", "请先在基础信息配置中选择项目")
            return

        self.project_selected.emit(project_id)

        window = self.window()
        if hasattr(window, "navigate_to_module_index"):
            if not window.navigate_to_module_index(1):
                QMessageBox.warning(self, "提示", "未找到调研访谈模块")
        else:
            QMessageBox.warning(self, "提示", "当前窗口不支持模块跳转")

    def _on_nav_clicked(self, key):
        """导航项点击"""
        for k, btn in self.nav_buttons.items():
            btn.setChecked(k == key)
        
        page_map = {"project": 0, "organization": 1, "team": 2, "parameters": 3}
        if key in page_map:
            self.stacked_widget.setCurrentIndex(page_map[key])

    def _on_new_project(self):
        """新建项目"""
        reply = QMessageBox.question(
            self, "新建项目", "确定要创建新项目吗？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.current_project_id = None
            self._clear_form()
            self.project_combo.setCurrentIndex(0)
            self.project_selected.emit(None)
            self.status_label.setText("新建项目，请填写信息")

    def _delete_project(self, project_id):
        """删除项目"""
        reply = QMessageBox.question(
            self, "确认删除", "确定要删除该项目吗？此操作不可恢复。",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        try:
            if self.db.delete_project(project_id):
                QMessageBox.information(self, "成功", "项目已删除")
                self._load_projects()
                if self.current_project_id == project_id:
                    self.current_project_id = None
                    self._clear_form()
                    self.project_combo.setCurrentIndex(0)
                    self.project_selected.emit(None)
                    self.status_label.setText("已删除当前项目")
            else:
                QMessageBox.warning(self, "提示", "删除失败")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"删除失败：{e}")

    def _on_project_changed(self, index):
        """项目切换"""
        project_id = self.project_combo.currentData()
        if project_id:
            self.current_project_id = project_id
            self._load_project_data(project_id)
            self.project_selected.emit(project_id)
            self._sync_project_selection(project_id)
            self.status_label.setText("已加载项目，请修改后保存")
        else:
            self.current_project_id = None
            self._clear_form()
            self.project_selected.emit(None)
            self._sync_project_selection(None)
            self.status_label.setText("新建项目，请填写信息")

    def _add_team_member(self):
        """添加团队成员"""
        dialog = TeamMemberDialog(self)
        if dialog.exec():
            data = dialog.get_member_data()
            row = self.team_table.rowCount()
            self.team_table.insertRow(row)
            self.team_table.setItem(row, 0, QTableWidgetItem(data['name']))
            self.team_table.setItem(row, 1, QTableWidgetItem(data['department']))
            self.team_table.setItem(row, 2, QTableWidgetItem(data['position']))
            self.team_table.setItem(row, 3, QTableWidgetItem(data['role']))
            self.team_table.setItem(row, 4, QTableWidgetItem(data['task_allocation']))

    def _edit_team_member(self):
        """编辑团队成员"""
        row = self.team_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "提示", "请先选择要编辑的成员")
            return
        
        data = {
            'name': self.team_table.item(row, 0).text(),
            'department': self.team_table.item(row, 1).text(),
            'position': self.team_table.item(row, 2).text(),
            'role': self.team_table.item(row, 3).text(),
            'task_allocation': self.team_table.item(row, 4).text()
        }
        
        dialog = TeamMemberDialog(self, data)
        if dialog.exec():
            new_data = dialog.get_member_data()
            self.team_table.setItem(row, 0, QTableWidgetItem(new_data['name']))
            self.team_table.setItem(row, 1, QTableWidgetItem(new_data['department']))
            self.team_table.setItem(row, 2, QTableWidgetItem(new_data['position']))
            self.team_table.setItem(row, 3, QTableWidgetItem(new_data['role']))
            self.team_table.setItem(row, 4, QTableWidgetItem(new_data['task_allocation']))

    def _delete_team_member(self):
        """删除团队成员"""
        row = self.team_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "提示", "请先选择要删除的成员")
            return
        
        reply = QMessageBox.question(
            self, "确认删除", "确定要删除该团队成员吗？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.team_table.removeRow(row)

    def _load_projects(self):
        """加载项目列表"""
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute("""
                SELECT id, name, organization, assessment_start_date, status
                FROM projects
                WHERE status != 'deleted'
                ORDER BY id DESC
            """)
            projects = cursor.fetchall()
            self.db._close_conn(conn)

            current_project_id = self.current_project_id
            self.project_combo.clear()
            self.project_combo.addItem("-- 选择项目或新建 --", None)
            for p in projects:
                self.project_combo.addItem(
                    f"{p['name']} - {p['organization'] or '未填写'}",
                    p['id']
                )
            self._refresh_project_table(projects)
            self._sync_project_selection(current_project_id)
        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            logger.warning("加载项目失败：%s", e)

    def _refresh_project_table(self, projects):
        """刷新项目情况列表"""
        self.project_list_table.setRowCount(0)

        for row, project in enumerate(projects):
            self.project_list_table.insertRow(row)

            id_item = QTableWidgetItem(str(project['id']))
            id_item.setData(Qt.ItemDataRole.UserRole, project['id'])
            self.project_list_table.setItem(row, 0, id_item)
            self.project_list_table.setItem(row, 1, QTableWidgetItem(project['name'] or ''))
            self.project_list_table.setItem(row, 2, QTableWidgetItem(project['organization'] or '未填写'))
            self.project_list_table.setItem(row, 3, QTableWidgetItem(project['assessment_start_date'] or ''))
            self.project_list_table.setItem(row, 4, QTableWidgetItem(project['status'] or 'active'))
            
            delete_btn = QPushButton("删除")
            delete_btn.setStyleSheet(
                styles.button_compact_style(
                    styles.COLORS['danger'], styles.COLORS['danger_hover']
                )
            )
            delete_btn.clicked.connect(lambda _, pid=project['id']: self._delete_project(pid))
            self.project_list_table.setCellWidget(row, 5, delete_btn)

    def _sync_project_selection(self, project_id):
        """同步下拉框与项目表选择状态"""
        combo_index = 0
        if project_id:
            for i in range(self.project_combo.count()):
                if self.project_combo.itemData(i) == project_id:
                    combo_index = i
                    break

        combo_blocked = self.project_combo.blockSignals(True)
        self.project_combo.setCurrentIndex(combo_index)
        self.project_combo.blockSignals(combo_blocked)

        table_blocked = self.project_list_table.blockSignals(True)
        self.project_list_table.clearSelection()
        if project_id:
            for row in range(self.project_list_table.rowCount()):
                item = self.project_list_table.item(row, 0)
                if item and item.data(Qt.ItemDataRole.UserRole) == project_id:
                    self.project_list_table.selectRow(row)
                    self.project_list_table.scrollToItem(item)
                    break
        self.project_list_table.blockSignals(table_blocked)

    def _on_project_table_changed(self):
        """点击项目表切换当前项目"""
        current_row = self.project_list_table.currentRow()
        if current_row < 0:
            return

        item = self.project_list_table.item(current_row, 0)
        if not item:
            return

        project_id = item.data(Qt.ItemDataRole.UserRole)
        for i in range(self.project_combo.count()):
            if self.project_combo.itemData(i) == project_id:
                self.project_combo.setCurrentIndex(i)
                break

    def _load_project_data(self, project_id):
        """加载项目数据"""
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            
            cursor.execute("SELECT * FROM projects WHERE id = ?", (project_id,))
            project = cursor.fetchone()
            
            if project:
                # 将sqlite3.Row对象转换为字典
                project = dict(project)
                
                self.project_name_edit.setText(project['name'] or '')
                
                if project.get('assessment_start_date'):
                    self.start_date_edit.setDate(QDate.fromString(project['assessment_start_date'], "yyyy-MM-dd"))
                if project.get('assessment_end_date'):
                    self.end_date_edit.setDate(QDate.fromString(project['assessment_end_date'], "yyyy-MM-dd"))
                
                self.org_name_edit.setText(project['organization'] or '')
                self.org_code_edit.setText(project.get('organization_code', ''))
                self.org_address_edit.setText(project.get('address', ''))
                self.contact_person_edit.setText(project.get('contact_person', ''))
                self.contact_phone_edit.setText(project.get('contact_phone', ''))
                self.data_security_officer_edit.setText(project.get('data_security_officer', ''))
                self.personal_info_officer_edit.setText(project.get('personal_info_officer', ''))
                
                org_type = project.get('organization_type', '请选择')
                idx = self.org_type_combo.findText(org_type)
                if idx >= 0:
                    self.org_type_combo.setCurrentIndex(idx)
                
                self.industry_edit.setText(project.get('industry', ''))
                self.operating_region_edit.setText(project.get('operating_region', ''))
                
                foreign = '否'
                if project.get('foreign_capital'):
                    foreign = '是-已上市'
                idx = self.foreign_capital_combo.findText(foreign)
                if idx >= 0:
                    self.foreign_capital_combo.setCurrentIndex(idx)
                
                self.assessment_scope_edit.setPlainText(project.get('assessment_scope', ''))

                # 适用情形判定字段
                atype = project.get('assessment_type') or '自评估'
                atype_idx = self.assessment_type_combo.findText(atype)
                if atype_idx >= 0:
                    self.assessment_type_combo.setCurrentIndex(atype_idx)
                self.important_data_check.setChecked(bool(project.get('involves_important_data')))
                self.core_data_check.setChecked(bool(project.get('involves_core_data')))
                self.personal_info_check.setChecked(bool(project.get('involves_personal_info')))
                self.data_exit_check.setChecked(bool(project.get('data_exit')))

                self.team_table.setRowCount(0)
                cursor.execute("SELECT * FROM assessment_team WHERE project_id = ?", (project_id,))
                members = cursor.fetchall()
                for m in members:
                    # 将sqlite3.Row对象转换为字典
                    m = dict(m)
                    row = self.team_table.rowCount()
                    self.team_table.insertRow(row)
                    self.team_table.setItem(row, 0, QTableWidgetItem(m['name'] or ''))
                    self.team_table.setItem(row, 1, QTableWidgetItem(m['department'] or ''))
                    self.team_table.setItem(row, 2, QTableWidgetItem(m['position'] or ''))
                    self.team_table.setItem(row, 3, QTableWidgetItem(m['role'] or ''))
                    self.team_table.setItem(row, 4, QTableWidgetItem(m['task_allocation'] or ''))
            
            self.db._close_conn(conn)
        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            logger.warning("加载项目数据失败：%s", e)

    def _clear_form(self):
        """清空表单"""
        self.project_name_edit.clear()
        self.start_date_edit.setDate(QDate.currentDate())
        self.end_date_edit.setDate(QDate.currentDate().addMonths(1))
        
        self.org_name_edit.clear()
        self.org_code_edit.clear()
        self.org_address_edit.clear()
        self.contact_person_edit.clear()
        self.contact_phone_edit.clear()
        self.data_security_officer_edit.clear()
        self.personal_info_officer_edit.clear()
        self.org_type_combo.setCurrentIndex(0)
        self.industry_edit.clear()
        self.operating_region_edit.clear()
        self.foreign_capital_combo.setCurrentIndex(0)

        self.assessment_type_combo.setCurrentIndex(0)
        self.important_data_check.setChecked(False)
        self.core_data_check.setChecked(False)
        self.personal_info_check.setChecked(False)
        self.data_exit_check.setChecked(False)

        self.assessment_scope_edit.clear()
        self.team_table.setRowCount(0)

    def save_basic_info(self):
        """保存基础信息"""
        if not self.project_name_edit.text().strip():
            QMessageBox.warning(self, "提示", "请输入项目名称")
            self._on_nav_clicked("project")
            self.project_name_edit.setFocus()
            return
        
        if not self.org_name_edit.text().strip():
            QMessageBox.warning(self, "提示", "请输入被评估单位名称")
            self._on_nav_clicked("organization")
            self.org_name_edit.setFocus()
            return
        
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            
            user_id = None
            if self.current_user:
                user_id = getattr(self.current_user, 'id', None) or self.current_user.get('id')
            
            if self.current_project_id:
                cursor.execute('''
                    UPDATE projects SET
                        name = ?, organization = ?, organization_code = ?,
                        address = ?, contact_person = ?, contact_phone = ?,
                        data_security_officer = ?, personal_info_officer = ?,
                        organization_type = ?, industry = ?, operating_region = ?,
                        foreign_capital = ?, assessment_start_date = ?,
                        assessment_end_date = ?, assessment_scope = ?,
                        assessment_type = ?, involves_important_data = ?,
                        involves_core_data = ?, involves_personal_info = ?, data_exit = ?,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                ''', (
                    self.project_name_edit.text().strip(),
                    self.org_name_edit.text().strip(),
                    self.org_code_edit.text().strip(),
                    self.org_address_edit.text().strip(),
                    self.contact_person_edit.text().strip(),
                    self.contact_phone_edit.text().strip(),
                    self.data_security_officer_edit.text().strip(),
                    self.personal_info_officer_edit.text().strip(),
                    self.org_type_combo.currentText(),
                    self.industry_edit.text().strip(),
                    self.operating_region_edit.text().strip(),
                    self.foreign_capital_combo.currentText() != "否",
                    self.start_date_edit.date().toString("yyyy-MM-dd"),
                    self.end_date_edit.date().toString("yyyy-MM-dd"),
                    self.assessment_scope_edit.toPlainText().strip(),
                    self.assessment_type_combo.currentText(),
                    1 if self.important_data_check.isChecked() else 0,
                    1 if self.core_data_check.isChecked() else 0,
                    1 if self.personal_info_check.isChecked() else 0,
                    1 if self.data_exit_check.isChecked() else 0,
                    self.current_project_id
                ))
                project_id = self.current_project_id
            else:
                cursor.execute('''
                    INSERT INTO projects (
                        name, organization, organization_code, address,
                        contact_person, contact_phone, data_security_officer,
                        personal_info_officer, organization_type, industry,
                        operating_region, foreign_capital,
                        assessment_start_date, assessment_end_date, assessment_scope,
                        assessment_type, involves_important_data, involves_core_data,
                        involves_personal_info, data_exit,
                        status, created_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    self.project_name_edit.text().strip(),
                    self.org_name_edit.text().strip(),
                    self.org_code_edit.text().strip(),
                    self.org_address_edit.text().strip(),
                    self.contact_person_edit.text().strip(),
                    self.contact_phone_edit.text().strip(),
                    self.data_security_officer_edit.text().strip(),
                    self.personal_info_officer_edit.text().strip(),
                    self.org_type_combo.currentText(),
                    self.industry_edit.text().strip(),
                    self.operating_region_edit.text().strip(),
                    self.foreign_capital_combo.currentText() != "否",
                    self.start_date_edit.date().toString("yyyy-MM-dd"),
                    self.end_date_edit.date().toString("yyyy-MM-dd"),
                    self.assessment_scope_edit.toPlainText().strip(),
                    self.assessment_type_combo.currentText(),
                    1 if self.important_data_check.isChecked() else 0,
                    1 if self.core_data_check.isChecked() else 0,
                    1 if self.personal_info_check.isChecked() else 0,
                    1 if self.data_exit_check.isChecked() else 0,
                    'active',
                    user_id
                ))
                project_id = cursor.lastrowid
                self.current_project_id = project_id
            
            # 保存团队成员
            cursor.execute("DELETE FROM assessment_team WHERE project_id = ?", (project_id,))
            for row in range(self.team_table.rowCount()):
                name_item = self.team_table.item(row, 0)
                if name_item and name_item.text().strip():
                    dept_item = self.team_table.item(row, 1)
                    pos_item = self.team_table.item(row, 2)
                    role_item = self.team_table.item(row, 3)
                    task_item = self.team_table.item(row, 4)
                    
                    cursor.execute('''
                        INSERT INTO assessment_team
                        (project_id, name, department, position, role, task_allocation)
                        VALUES (?, ?, ?, ?, ?, ?)
                    ''', (
                        project_id,
                        name_item.text().strip(),
                        dept_item.text().strip() if dept_item else '',
                        pos_item.text().strip() if pos_item else '',
                        role_item.text().strip() if role_item else '',
                        task_item.text().strip() if task_item else ''
                    ))
            
            conn.commit()
            self.db._close_conn(conn)
            
            self._load_projects()
            
            for i in range(self.project_combo.count()):
                if self.project_combo.itemData(i) == project_id:
                    self.project_combo.setCurrentIndex(i)
                    break
            
            self.status_label.setText("保存成功！")
            QMessageBox.information(self, "成功", "基础信息保存成功！")
            
        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            logger.error("保存失败：%s", e)
            QMessageBox.critical(self, "错误", f"保存失败: {e}")
