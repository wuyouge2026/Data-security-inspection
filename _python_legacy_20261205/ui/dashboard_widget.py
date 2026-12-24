# -*- coding: utf-8 -*-
"""
仪表盘（缺失补齐 A4，对齐 Go Dashboard.vue）

内容：欢迎统计（当前用户 / 项目数 / 当前项目）、三步上手引导、
运行状态（数据库自检）、模块说明。
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QGridLayout, QScrollArea
)
from PyQt6.QtGui import QFont
from . import ui_styles as styles


class DashboardWidget(QWidget):
    """仪表盘页面"""

    def __init__(self, db_manager, current_user, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None
        self._init_ui()
        self.refresh()

    def _stat_card(self, key_label: str) -> tuple:
        """构建统计卡片（k=标签，v=数值），返回 (frame, value_label)"""
        card = QFrame()
        card.setStyleSheet(f"""
            QFrame {{
                background-color: {styles.COLORS['white']};
                border: 1px solid {styles.COLORS['border']};
                border-radius: 8px;
                padding: 12px;
            }}
        """)
        layout = QVBoxLayout(card)
        k = QLabel(key_label)
        k.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        v = QLabel("—")
        v.setObjectName("statValue")
        v.setFont(QFont("Microsoft YaHei", 16, QFont.Weight.Bold))
        v.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        layout.addWidget(k)
        layout.addWidget(v)
        return card, v

    def _info_card(self, title: str, body_widget: QWidget) -> QFrame:
        card = QFrame()
        card.setStyleSheet(f"""
            QFrame {{
                background-color: {styles.COLORS['white']};
                border: 1px solid {styles.COLORS['border']};
                border-radius: 8px;
                padding: 12px;
            }}
        """)
        layout = QVBoxLayout(card)
        h = QLabel(title)
        h.setFont(QFont("Microsoft YaHei", 11, QFont.Weight.Bold))
        h.setStyleSheet(f"color: {styles.COLORS['primary']};")
        layout.addWidget(h)
        layout.addWidget(body_widget)
        return card

    def _init_ui(self):
        # 页面级滚动容器（与其余页面一致，防止内容超高等时被压缩）
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(styles.SCROLL_STYLE)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(14)

        head = QLabel("仪表盘")
        head.setFont(QFont("Microsoft YaHei", 15, QFont.Weight.Bold))
        head.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        layout.addWidget(head)

        # 统计卡片行
        stats_row = QHBoxLayout()
        stats_row.setSpacing(12)
        self._user_card, self.user_value = self._stat_card("当前用户")
        self._proj_card, self.project_count_value = self._stat_card("评估项目")
        self._cur_card, self.current_project_value = self._stat_card("当前评估项目")
        self._item_card, self.item_count_value = self._stat_card("访谈题库条目")
        for card in (self._user_card, self._proj_card, self._cur_card, self._item_card):
            stats_row.addWidget(card)
        layout.addLayout(stats_row)

        # 引导 + 运行状态
        grid = QGridLayout()
        grid.setSpacing(12)

        guide_body = QLabel(
            "① 在“基础信息配置”中新建评估项目并填写企业信息 →\n"
            "② 按导航 2~5 逐模块完成调研访谈、风险识别、分析与处置 →\n"
            "③ 在“报告生成”中预览并导出 GB/T 45577-2025 评估报告"
        )
        guide_body.setWordWrap(True)
        guide_body.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        grid.addWidget(self._info_card("开始使用：三步完成第一次评估", guide_body), 0, 0)

        self.status_value = QLabel("检查中…")
        self.status_value.setWordWrap(True)
        self.status_value.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        grid.addWidget(self._info_card("运行状态", self.status_value), 0, 1)

        module_body = QLabel(
            "基础信息配置：项目/团队/业务系统/数据资产台账\n"
            "调研访谈：GB/T 45577 题库逐项判定 + 佐证材料加密上传\n"
            "风险识别 / 分析 / 处置：标准定性矩阵 + 乘积法量化\n"
            "证据导入 / 技术核查 / 漏洞库：工具工作台、主动扫描与主动核查能力（管理员）"
        )
        module_body.setWordWrap(True)
        module_body.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        grid.addWidget(self._info_card("模块说明", module_body), 1, 0, 1, 2)

        layout.addLayout(grid)
        layout.addStretch()

        scroll.setWidget(container)
        outer.addWidget(scroll)

    # ---------- 数据刷新 ----------

    def set_current_user(self, user):
        self.current_user = user
        self.refresh()

    def set_current_project(self, project_id):
        self.current_project_id = project_id
        self.refresh()

    def refresh(self):
        """刷新统计与运行状态（异常静默降级，不打断页面）"""
        try:
            name = getattr(self.current_user, "username", None) or "未登录"
            self.user_value.setText(name)
            status = self.db.db_status()
            self.project_count_value.setText(str(status.get("projects", 0)))
            self.item_count_value.setText(str(status.get("interview_items", 0)))
            size_kb = status.get("size", 0) / 1024
            self.status_value.setText(
                f"数据库正常（{status.get('status')}）\n"
                f"用户 {status.get('users', 0)} · 题库 {status.get('interview_items', 0)} 条 · "
                f"库文件 {size_kb:.0f} KB"
            )
        except Exception as e:
            self.status_value.setText(f"数据库状态获取失败：{e}")
        # 当前项目名
        try:
            project_name = "未选择项目"
            if self.current_project_id:
                with self.db._conn_ctx() as conn:
                    row = conn.execute(
                        "SELECT name FROM projects WHERE id = ?",
                        (self.current_project_id,)).fetchone()
                if row:
                    project_name = row["name"]
            self.current_project_value.setText(project_name)
        except Exception:
            self.current_project_value.setText("未选择项目")
