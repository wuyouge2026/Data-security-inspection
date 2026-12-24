# -*- coding: utf-8 -*-
"""
单机版数据安全风险评估软件 - 风险识别模块
"""

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
    QHeaderView,
    QComboBox,
)

from . import ui_styles as styles


DIMENSIONS = [
    "数据安全管理",
    "数据处理活动",
    "数据安全技术",
    "个人信息保护",
    "选填",
]

# 典型数据安全风险类型（GB/T 45577-2025 附录 B 表 B.1，共 23 类）
TYPICAL_RISK_TYPES = [
    "数据泄露风险", "数据篡改风险", "数据破坏风险", "数据丢失风险",
    "数据滥用风险", "数据伪造风险", "违法违规获取数据", "违法违规出售数据",
    "违法违规保存数据", "违法违规利用数据", "违法违规提供数据", "违法违规公开数据",
    "违法违规购买数据", "违法违规出境数据", "超范围处理数据", "数据处理缺乏正当性",
    "未有效保障个人信息主体权利", "违法违规收集使用App个人信息", "数据处理缺乏公平公正",
    "数据处理抵赖风险", "数据不可控风险", "数据推断风险", "其他风险",
]

# 数据处理活动类型（标准 3.3 + 附录 A.2）
DATA_ACTIVITY_OPTIONS = [
    "数据收集", "数据存储", "数据使用和加工", "数据传输",
    "数据提供", "数据公开", "数据删除", "数据出境", "不涉及",
]


class RiskIdentificationWidget(QWidget):
    """风险识别组件"""

    def __init__(self, db_manager, current_user, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None
        self.tables = {}
        self._init_ui()
        self._load_projects()

    def _init_ui(self):
        main_layout = QVBoxLayout()
        main_layout.setSpacing(0)
        main_layout.setContentsMargins(0, 0, 0, 0)

        header = QWidget()
        header.setStyleSheet(
            f"background-color: {styles.COLORS['white']}; border-bottom: 1px solid {styles.COLORS['border']}; padding: 10px 20px;"
        )
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)

        title = QLabel("风险识别")
        title.setFont(QFont("Microsoft YaHei", 14, QFont.Weight.Bold))
        title.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        header_layout.addWidget(title)
        header_layout.addStretch()

        header_layout.addWidget(QLabel("当前项目:"))
        self.project_combo = QComboBox()
        self.project_combo.setMinimumWidth(220)
        self.project_combo.setStyleSheet(styles.COMBO_STYLE)
        self.project_combo.setEnabled(False)
        self.project_combo.currentIndexChanged.connect(self._on_project_changed)
        header_layout.addWidget(self.project_combo)

        generate_btn = QPushButton("从调研访谈生成风险")
        generate_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        generate_btn.clicked.connect(self._generate_risks_from_interview)
        header_layout.addWidget(generate_btn)

        main_layout.addWidget(header)

        # 数据出境提示条（8.1：涉及出境未按要求评估应直接判定风险）
        self.exit_banner = QLabel("")
        self.exit_banner.setStyleSheet(
            f"color: {styles.COLORS['warning_hover']}; background-color: {styles.COLORS['warning_light']}; "
            f"border: 1px solid #FDE68A; border-left: 3px solid {styles.COLORS['warning']}; "
            f"border-radius: 6px; padding: 8px 12px; font-size: 12px;"
        )
        self.exit_banner.setWordWrap(True)
        self.exit_banner.setVisible(False)
        banner_row = QHBoxLayout()
        banner_row.setContentsMargins(20, 8, 20, 0)
        banner_row.addWidget(self.exit_banner, 1)
        self.exit_gen_btn = QPushButton("一键生成出境合规风险")
        self.exit_gen_btn.setStyleSheet(styles.BUTTON_DANGER_STYLE)
        self.exit_gen_btn.clicked.connect(self._generate_exit_risk)
        self.exit_gen_btn.setVisible(False)
        banner_row.addWidget(self.exit_gen_btn)
        main_layout.addLayout(banner_row)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(styles.SCROLL_STYLE)

        container = QWidget()
        layout = QVBoxLayout()
        layout.setSpacing(15)
        layout.setContentsMargins(20, 20, 20, 20)

        self.tab_widget = QTabWidget()
        self.tab_widget.setStyleSheet(styles.TAB_STYLE)
        for dimension in DIMENSIONS:
            self._add_dimension_tab(dimension)

        layout.addWidget(self.tab_widget)
        container.setLayout(layout)
        scroll.setWidget(container)

        main_layout.addWidget(scroll)
        self.setLayout(main_layout)

    def _add_dimension_tab(self, dimension: str):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        top_row = QHBoxLayout()
        top_row.addWidget(QLabel(f"{dimension}风险:"))

        add_btn = QPushButton("新增风险")
        add_btn.clicked.connect(lambda _=False, d=dimension: self._add_risk(d))
        top_row.addWidget(add_btn)

        edit_btn = QPushButton("编辑")
        edit_btn.clicked.connect(lambda _=False, d=dimension: self._edit_risk(d))
        top_row.addWidget(edit_btn)

        del_btn = QPushButton("删除")
        del_btn.clicked.connect(lambda _=False, d=dimension: self._delete_risk(d))
        top_row.addWidget(del_btn)
        top_row.addStretch()
        layout.addLayout(top_row)

        table = QTableWidget()
        table.setColumnCount(7)
        table.setHorizontalHeaderLabels(
            ["风险类别", "风险描述", "风险源描述", "受影响面", "当前防护措施", "风险类型", "涉及数据处理活动"]
        )
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setStyleSheet(styles.TABLE_STYLE)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.tables[dimension] = table
        layout.addWidget(table)

        self.tab_widget.addTab(tab, dimension)

    def _load_projects(self):
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT id, name, organization FROM projects WHERE status != 'deleted' ORDER BY id DESC")
            projects = cursor.fetchall()
            self.db._close_conn(conn)

            blocked = self.project_combo.blockSignals(True)
            self.project_combo.clear()
            self.project_combo.addItem("-- 请选择项目 --", None)
            for project in projects:
                self.project_combo.addItem(
                    f"{project['name']} ({project['organization'] or '未填写'})",
                    project['id']
                )
            self.project_combo.blockSignals(blocked)
        except Exception as e:
            QMessageBox.warning(self, "错误", f"加载项目列表失败: {e}")

    def _sync_project_combo(self):
        combo_index = 0
        if self.current_project_id:
            for i in range(self.project_combo.count()):
                if self.project_combo.itemData(i) == self.current_project_id:
                    combo_index = i
                    break

        blocked = self.project_combo.blockSignals(True)
        self.project_combo.setCurrentIndex(combo_index)
        self.project_combo.blockSignals(blocked)

    def set_current_project(self, project_id):
        self._load_projects()
        self.current_project_id = project_id
        self._sync_project_combo()
        self._load_risks()

    def _on_project_changed(self, index):
        self.current_project_id = self.project_combo.currentData()
        self._load_risks()

    def _load_risks(self):
        for table in self.tables.values():
            table.setRowCount(0)

        if not self.current_project_id:
            return

        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT id, risk_dimension, risk_category, risk_description, risk_source,
                       affected_assets, current_measures, risk_type, related_activities
                FROM risks
                WHERE project_id = ?
                ORDER BY id DESC
                """,
                (self.current_project_id,),
            )
            rows = cursor.fetchall()
            self.db._close_conn(conn)

            for row in rows:
                dimension = row["risk_dimension"] if row["risk_dimension"] in self.tables else "选填"
                table = self.tables[dimension]
                table_row = table.rowCount()
                table.insertRow(table_row)

                item0 = QTableWidgetItem(row["risk_category"] or "")
                item0.setData(Qt.ItemDataRole.UserRole, row["id"])
                table.setItem(table_row, 0, item0)
                table.setItem(table_row, 1, QTableWidgetItem(row["risk_description"] or ""))
                table.setItem(table_row, 2, QTableWidgetItem(row["risk_source"] or ""))
                table.setItem(table_row, 3, QTableWidgetItem(row["affected_assets"] or ""))
                table.setItem(table_row, 4, QTableWidgetItem(row["current_measures"] or ""))
                table.setItem(table_row, 5, QTableWidgetItem(row["risk_type"] or ""))
                table.setItem(table_row, 6, QTableWidgetItem(row["related_activities"] or ""))

            # 数据出境提示（5.4/8.1）：项目标记涉及出境时提示确认评估义务
            self._update_exit_banner()
        except Exception as e:
            QMessageBox.warning(self, "错误", f"加载风险列表失败: {e}")

    def _update_exit_banner(self):
        """按项目出境标记显示/隐藏出境合规提示条"""
        show = False
        if self.current_project_id:
            try:
                conn = self.db._get_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT data_exit FROM projects WHERE id = ?", (self.current_project_id,))
                row = cursor.fetchone()
                self.db._close_conn(conn)
                show = bool(row and row["data_exit"])
            except Exception:
                show = False
        self.exit_banner.setVisible(show)
        self.exit_gen_btn.setVisible(show)
        if show:
            self.exit_banner.setText(
                "⚠ 本项目已标记“涉及数据出境”。按 GB/T 45577-2025 第 8.1 条，若未按要求开展数据出境安全评估，"
                "应直接判定存在安全风险——请确认出境安全评估开展情况，必要时点击右侧按钮生成出境合规风险。"
            )

    def _generate_exit_risk(self):
        """一键生成数据出境合规风险（8.1 直接判定规则）"""
        if not self.current_project_id:
            return
        reply = QMessageBox.question(
            self,
            "生成出境合规风险",
            "将新增一条“违法违规出境数据”风险（数据出境未按要求开展安全评估）。是否继续？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            user_id = None
            if self.current_user:
                user_id = getattr(self.current_user, "id", None)
                if user_id is None and isinstance(self.current_user, dict):
                    user_id = self.current_user.get("id")
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO risks
                (project_id, risk_dimension, risk_category, risk_description, risk_source,
                 affected_assets, current_measures, risk_type, related_activities, created_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self.current_project_id,
                    "数据处理活动",
                    "数据出境",
                    "涉及数据出境但未按要求开展数据出境安全评估（GB/T 45577-2025 8.1 直接判定）",
                    "标准符合性检查",
                    "出境数据（类型与级别待补充）",
                    "未确认",
                    "违法违规出境数据",
                    "数据出境",
                    user_id,
                ),
            )
            conn.commit()
            self.db._close_conn(conn)
            self._load_risks()
        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            QMessageBox.warning(self, "错误", f"生成出境风险失败: {e}")

    def _get_table(self, dimension: str):
        return self.tables[dimension]

    def _get_selected_risk_id(self, table: QTableWidget):
        row = table.currentRow()
        if row < 0:
            return None
        item = table.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _add_risk(self, dimension: str):
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目！")
            return

        dialog = RiskDialog(dimension, self)
        if dialog.exec():
            data = dialog.get_data()
            self._insert_risk(data)
            self._load_risks()

    def _edit_risk(self, dimension: str):
        table = self._get_table(dimension)
        risk_id = self._get_selected_risk_id(table)
        if not risk_id:
            QMessageBox.warning(self, "提示", "请先选择要编辑的风险")
            return

            risk_data = {
                "risk_category": table.item(table.currentRow(), 0).text(),
                "risk_description": table.item(table.currentRow(), 1).text(),
                "risk_source": table.item(table.currentRow(), 2).text(),
                "affected_assets": table.item(table.currentRow(), 3).text(),
                "current_measures": table.item(table.currentRow(), 4).text(),
                "risk_type": table.item(table.currentRow(), 5).text() if table.item(table.currentRow(), 5) else "",
                "related_activities": table.item(table.currentRow(), 6).text() if table.item(table.currentRow(), 6) else "",
            }

        dialog = RiskDialog(dimension, self, risk_data)
        if dialog.exec():
            data = dialog.get_data()
            self._update_risk(risk_id, data)
            self._load_risks()

    def _delete_risk(self, dimension: str):
        table = self._get_table(dimension)
        risk_id = self._get_selected_risk_id(table)
        if not risk_id:
            QMessageBox.warning(self, "提示", "请先选择要删除的风险")
            return

        reply = QMessageBox.question(
            self,
            "确认删除",
            "确定要删除选中的风险吗？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute("DELETE FROM risks WHERE id = ?", (risk_id,))
            conn.commit()
            self.db._close_conn(conn)
            self._load_risks()
        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            QMessageBox.warning(self, "错误", f"删除风险失败: {e}")

    def _insert_risk(self, data: dict):
        user_id = None
        if self.current_user:
            user_id = getattr(self.current_user, "id", None)
            if user_id is None and isinstance(self.current_user, dict):
                user_id = self.current_user.get("id")

        conn = None
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO risks
                (project_id, risk_dimension, risk_category, risk_description, risk_source,
                 affected_assets, current_measures, risk_type, related_activities, created_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self.current_project_id,
                    data["risk_dimension"],
                    data["risk_category"],
                    data["risk_description"],
                    data["risk_source"],
                    data["affected_assets"],
                    data["current_measures"],
                    data.get("risk_type", ""),
                    data.get("related_activities", ""),
                    user_id,
                ),
            )
            conn.commit()
            self.db._close_conn(conn)
        except Exception as e:
            if conn:
                try:
                    self.db._close_conn(conn)
                except Exception:
                    pass
            raise e

    def _update_risk(self, risk_id: int, data: dict):
        conn = None
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                UPDATE risks
                SET risk_dimension = ?, risk_category = ?, risk_description = ?, risk_source = ?,
                    affected_assets = ?, current_measures = ?, risk_type = ?, related_activities = ?
                WHERE id = ?
                """,
                (
                    data["risk_dimension"],
                    data["risk_category"],
                    data["risk_description"],
                    data["risk_source"],
                    data["affected_assets"],
                    data["current_measures"],
                    data.get("risk_type", ""),
                    data.get("related_activities", ""),
                    risk_id,
                ),
            )
            conn.commit()
            self.db._close_conn(conn)
        except Exception as e:
            if conn:
                try:
                    self.db._close_conn(conn)
                except Exception:
                    pass
            raise e

    def _generate_risks_from_interview(self):
        if not self.current_project_id:
            QMessageBox.warning(self, "警告", "请先选择项目！")
            return

        try:
            interview_results = self.db.get_interview_results(self.current_project_id)
            if not interview_results:
                QMessageBox.information(self, "提示", "该项目暂无调研访谈结果")
                return

            candidates = [r for r in interview_results if r.get("result") in ("不符合", "部分符合")]
            if not candidates:
                QMessageBox.information(self, "提示", "当前访谈结果中没有需要生成的风险")
                return

            inserted = 0
            conn = self.db._get_connection()
            cursor = conn.cursor()

            for result in candidates:
                dimension = self._map_major_category_to_dimension(result.get("major_category", ""))
                risk_category = result.get("sub_category") or "未分类"
                risk_description = result.get("risk_description") or result.get("content") or "访谈发现风险"

                cursor.execute(
                    """
                    SELECT id FROM risks
                    WHERE project_id = ? AND risk_dimension = ? AND risk_category = ? AND risk_description = ?
                    """,
                    (self.current_project_id, dimension, risk_category, risk_description),
                )
                if cursor.fetchone():
                    continue

                cursor.execute(
                    """
                    INSERT INTO risks
                    (project_id, risk_dimension, risk_category, risk_description, risk_source, affected_assets, current_measures, created_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        self.current_project_id,
                        dimension,
                        risk_category,
                        risk_description,
                        "调研访谈发现",
                        result.get("assessment_object") or "",
                        "",
                        self._get_user_id(),
                    ),
                )
                inserted += 1

            conn.commit()
            self.db._close_conn(conn)
            self._load_risks()
            QMessageBox.information(self, "成功", f"已生成 {inserted} 条风险")
        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            QMessageBox.warning(self, "错误", f"生成风险失败: {e}")

    def _get_user_id(self):
        if not self.current_user:
            return None
        user_id = getattr(self.current_user, "id", None)
        if user_id is None and isinstance(self.current_user, dict):
            user_id = self.current_user.get("id")
        return user_id

    def _map_major_category_to_dimension(self, major_category: str) -> str:
        if not major_category:
            return "选填"
        text = major_category
        if text[:1].isdigit():
            parts = text.split(" ", 1)
            if len(parts) == 2:
                text = parts[1]
        mapping = {
            "数据安全管理": "数据安全管理",
            "数据处理活动": "数据处理活动",
            "数据安全技术": "数据安全技术",
            "个人信息保护": "个人信息保护",
        }
        return mapping.get(text, "选填")


class RiskDialog(QDialog):
    """风险编辑对话框"""

    def __init__(self, dimension, parent=None, risk_data=None):
        if isinstance(parent, dict) and risk_data is None:
            risk_data = parent
            parent = None

        super().__init__(parent)
        self.dimension = dimension
        self.setWindowTitle(f"编辑风险 - {dimension}")
        self.setFixedSize(720, 640)
        self._init_ui(risk_data or {})

    def _init_ui(self, risk_data):
        layout = QVBoxLayout()

        row = QHBoxLayout()
        row.addWidget(QLabel("风险类型:"))
        self.risk_type_combo = QComboBox()
        self.risk_type_combo.setEditable(True)
        self.risk_type_combo.addItems(TYPICAL_RISK_TYPES)
        self.risk_type_combo.setCurrentText(risk_data.get("risk_type", ""))
        self.risk_type_combo.setStyleSheet(styles.COMBO_STYLE)
        self.risk_type_combo.setMinimumHeight(36)
        row.addWidget(self.risk_type_combo, 1)
        row.addWidget(QLabel("涉及数据处理活动:"))
        self.activities_combo = QComboBox()
        self.activities_combo.setEditable(True)
        self.activities_combo.addItems(DATA_ACTIVITY_OPTIONS)
        self.activities_combo.setCurrentText(risk_data.get("related_activities", ""))
        self.activities_combo.setStyleSheet(styles.COMBO_STYLE)
        self.activities_combo.setMinimumHeight(36)
        row.addWidget(self.activities_combo, 1)
        layout.addLayout(row)

        row = QHBoxLayout()
        row.addWidget(QLabel("风险类别 *:"))
        self.category_edit = QLineEdit()
        self.category_edit.setPlaceholderText("请输入风险类别")
        self.category_edit.setText(risk_data.get("risk_category", ""))
        row.addWidget(self.category_edit)
        layout.addLayout(row)

        row = QHBoxLayout()
        row.addWidget(QLabel("风险描述 *:"))
        self.description_edit = QTextEdit()
        self.description_edit.setMaximumHeight(120)
        self.description_edit.setPlaceholderText("请输入风险描述")
        self.description_edit.setPlainText(risk_data.get("risk_description", ""))
        row.addWidget(self.description_edit)
        layout.addLayout(row)

        row = QHBoxLayout()
        row.addWidget(QLabel("风险源描述:"))
        self.source_edit = QTextEdit()
        self.source_edit.setMaximumHeight(80)
        self.source_edit.setPlaceholderText(
            "填写风险源（威胁/脆弱性/隐患），如：访问某数据时身份鉴别信息不健全，可能被攻击者或内部员工访问、下载"
        )
        self.source_edit.setPlainText(risk_data.get("risk_source", ""))
        row.addWidget(self.source_edit)
        layout.addLayout(row)

        row = QHBoxLayout()
        row.addWidget(QLabel("受影响面:"))
        self.assets_edit = QTextEdit()
        self.assets_edit.setMaximumHeight(80)
        self.assets_edit.setPlainText(risk_data.get("affected_assets", ""))
        self.assets_edit.setPlaceholderText(
            "涉及的数据及类型、级别，如：涉及 100 万条客户姓名与手机号（个人信息）"
        )
        row.addWidget(self.assets_edit)
        layout.addLayout(row)

        row = QHBoxLayout()
        row.addWidget(QLabel("当前防护措施:"))
        self.measures_edit = QTextEdit()
        self.measures_edit.setMaximumHeight(80)
        self.measures_edit.setPlainText(risk_data.get("current_measures", ""))
        row.addWidget(self.measures_edit)
        layout.addLayout(row)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        save_btn = QPushButton("保存")
        save_btn.clicked.connect(self.accept)
        btn_row.addWidget(save_btn)
        cancel_btn = QPushButton("取消")
        cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(cancel_btn)
        layout.addLayout(btn_row)

        self.setLayout(layout)

    def get_data(self):
        return {
            "risk_dimension": self.dimension,
            "risk_type": self.risk_type_combo.currentText().strip(),
            "risk_category": self.category_edit.text().strip(),
            "risk_description": self.description_edit.toPlainText().strip(),
            "risk_source": self.source_edit.toPlainText().strip(),
            "affected_assets": self.assets_edit.toPlainText().strip(),
            "current_measures": self.measures_edit.toPlainText().strip(),
            "related_activities": self.activities_combo.currentText().strip(),
        }

    def accept(self):
        if not self.category_edit.text().strip():
            QMessageBox.warning(self, "提示", "请输入风险类别")
            return
        if not self.description_edit.toPlainText().strip():
            QMessageBox.warning(self, "提示", "请输入风险描述")
            return
        super().accept()
