# -*- coding: utf-8 -*-
"""层次 B 主动核查（兼容包装，已并入「技术核查」工作台）。

保留本模块仅为兼容既有导入路径；实际扫描面板位于 ui/layerb_panel.py，
在技术核查工作台内作为「主动扫描」选项卡使用。
"""
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit

from . import ui_styles as styles
from .layerb_panel import LayerBPanel


class LayerBWidget(QWidget):
    """独立页包装（保留旧入口；导航已移除，建议使用技术核查工作台）。"""

    def __init__(self, db_manager, current_user, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)

        tip = QLabel("主动扫描已并入「技术核查」工作台；本页为兼容入口。")
        tip.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        layout.addWidget(tip)

        auth_row = QHBoxLayout()
        auth_row.addWidget(QLabel("授权凭证:"))
        self.auth_edit = QLineEdit()
        self.auth_edit.setPlaceholderText("如：授权书编号 / 工单号（写入审计日志）")
        self.auth_edit.setStyleSheet(styles.LINE_EDIT_STYLE)
        auth_row.addWidget(self.auth_edit, 1)
        layout.addLayout(auth_row)

        self.panel = LayerBPanel(db_manager, current_user)
        self.auth_edit.textChanged.connect(self.panel.set_authorization)
        layout.addWidget(self.panel, 1)

    def set_current_project(self, project_id):
        self.current_project_id = project_id
        self.panel.set_current_project(project_id)

    def set_current_user(self, user):
        self.current_user = user
        self.panel.set_current_user(user)

    def refresh(self):
        self.panel.refresh()
