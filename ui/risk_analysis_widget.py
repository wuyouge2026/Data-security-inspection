"""
单机版数据安全风险评估软件 - 风险分析与可视化模块（统一样式版）
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QPushButton, QMessageBox, QDialog,
    QDialogButtonBox, QSpinBox, QDoubleSpinBox,
    QGroupBox, QRadioButton, QButtonGroup, QComboBox, QScrollArea
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from io import BytesIO
from utils import ChartUtil, ReportUtil
from database import DatabaseManager
from risk_engine import assess_risk, load_thresholds
from PIL import Image
import matplotlib.pyplot as plt
from . import ui_styles as styles


class RiskAnalysisWidget(QWidget):
    """风险分析组件"""

    def __init__(self, db_manager, current_user, parent=None):
        """初始化风险分析组件

        Args:
            db_manager: 数据库管理器
            current_user: 当前用户
            parent: 父部件
        """
        super().__init__(parent)

        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None
        self._risk_thresholds_cache = None  # 风险等级阈值缓存，加载/保存时刷新

        self._init_ui()

    def _init_ui(self):
        """初始化用户界面"""
        main_layout = QVBoxLayout()
        main_layout.setSpacing(0)
        main_layout.setContentsMargins(0, 0, 0, 0)

        # 顶部标题栏
        header = QWidget()
        header.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-bottom: 1px solid {styles.COLORS['gray_light']}; padding: 10px 20px;")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)

        title = QLabel("风险分析")
        title.setFont(QFont("Microsoft YaHei", 14, QFont.Weight.Bold))
        title.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        header_layout.addWidget(title)

        header_layout.addStretch()

        header_layout.addWidget(QLabel("当前项目:"))
        self.project_combo = QComboBox()
        self.project_combo.setMinimumWidth(200)
        self.project_combo.setStyleSheet(styles.COMBO_STYLE)
        self.project_combo.currentIndexChanged.connect(self._on_project_changed)
        self.project_combo.setEnabled(False)
        header_layout.addWidget(self.project_combo)

        analyze_btn = QPushButton("批量分析")
        analyze_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        analyze_btn.clicked.connect(self._batch_analyze)
        header_layout.addWidget(analyze_btn)

        main_layout.addWidget(header)

        # 内容区域
        content = QWidget()
        content_layout = QHBoxLayout(content)
        content_layout.setSpacing(15)
        content_layout.setContentsMargins(20, 20, 20, 20)

        # 左侧：风险列表
        left_widget = QWidget()
        left_widget.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-radius: 8px;")
        left_layout = QVBoxLayout(left_widget)
        left_layout.setContentsMargins(15, 15, 15, 15)

        list_label = QLabel("风险列表（点击进行详细分析）")
        list_label.setFont(QFont("Microsoft YaHei", 12, QFont.Weight.Bold))
        list_label.setStyleSheet(f"color: {styles.COLORS['text_primary']}; padding-bottom: 10px;")
        left_layout.addWidget(list_label)

        self.risk_table = QTableWidget()
        self.risk_table.setColumnCount(7)
        self.risk_table.setHorizontalHeaderLabels([
            "风险维度", "风险类别", "风险描述", "危害程度",
            "可能性", "风险得分", "风险等级"
        ])
        self.risk_table.setStyleSheet(styles.TABLE_STYLE)
        header = self.risk_table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.risk_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.risk_table.itemClicked.connect(self._on_risk_selected)
        self.risk_table.itemChanged.connect(self._on_table_item_changed)
        left_layout.addWidget(self.risk_table)

        content_layout.addWidget(left_widget, stretch=2)

        # 右侧：详细分析区域
        right_widget = QWidget()
        right_widget.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-radius: 8px;")
        right_layout = QVBoxLayout(right_widget)
        right_layout.setContentsMargins(20, 20, 20, 20)
        right_layout.setSpacing(15)

        # 当前选择的风险信息
        info_group = QGroupBox("当前选择的风险")
        info_group.setStyleSheet("QGroupBox { font-weight: bold; border: 2px solid #3498db; border-radius: 5px; margin-top: 10px; padding-top: 10px; }")
        info_layout = QVBoxLayout()
        
        self.current_risk_label = QLabel("未选择")
        self.current_risk_label.setStyleSheet("font-size: 13px; color: #2c3e50; padding: 5px;")
        self.current_risk_label.setWordWrap(True)
        info_layout.addWidget(self.current_risk_label)
        
        info_group.setLayout(info_layout)
        right_layout.addWidget(info_group)

        # 分析表单
        analysis_group = QGroupBox("风险分析参数")
        analysis_group.setStyleSheet("QGroupBox { font-weight: bold; border: 2px solid #27ae60; border-radius: 5px; margin-top: 10px; padding-top: 10px; }")
        analysis_layout = QVBoxLayout()
        analysis_layout.setSpacing(12)

        # 危害程度
        hazard_layout = QHBoxLayout()
        hazard_label = QLabel("危害程度（1-5）：")
        hazard_label.setStyleSheet("font-size: 13px; font-weight: bold;")
        hazard_layout.addWidget(hazard_label)
        self.hazard_spinbox = QSpinBox()
        self.hazard_spinbox.setRange(1, 5)
        self.hazard_spinbox.setValue(1)
        self.hazard_spinbox.setStyleSheet("QSpinBox { padding: 5px; border: 1px solid #bdc3c7; border-radius: 3px; font-size: 13px; }")
        self.hazard_spinbox.setMinimumWidth(80)
        self.hazard_spinbox.valueChanged.connect(self._update_risk_level)
        hazard_layout.addWidget(self.hazard_spinbox)
        hazard_layout.addStretch()
        analysis_layout.addLayout(hazard_layout)

        # 发生可能性
        likelihood_layout = QHBoxLayout()
        likelihood_label = QLabel("发生可能性（1-5）：")
        likelihood_label.setStyleSheet("font-size: 13px; font-weight: bold;")
        likelihood_layout.addWidget(likelihood_label)
        self.likelihood_spinbox = QSpinBox()
        self.likelihood_spinbox.setRange(1, 5)
        self.likelihood_spinbox.setValue(1)
        self.likelihood_spinbox.setStyleSheet("QSpinBox { padding: 5px; border: 1px solid #bdc3c7; border-radius: 3px; font-size: 13px; }")
        self.likelihood_spinbox.setMinimumWidth(80)
        self.likelihood_spinbox.valueChanged.connect(self._update_risk_level)
        likelihood_layout.addWidget(self.likelihood_spinbox)
        likelihood_layout.addStretch()
        analysis_layout.addLayout(likelihood_layout)

        # 风险等级（自动计算）
        level_layout = QHBoxLayout()
        level_label = QLabel("风险等级：")
        level_label.setStyleSheet("font-size: 13px; font-weight: bold;")
        level_layout.addWidget(level_label)
        self.risk_level_label = QLabel("待计算")
        self.risk_level_label.setStyleSheet("font-weight: bold; font-size: 14px; color: #e74c3c; padding: 5px 10px; background-color: #fadbd8; border-radius: 3px;")
        self.risk_level_label.setMinimumWidth(100)
        level_layout.addWidget(self.risk_level_label)
        level_layout.addStretch()
        analysis_layout.addLayout(level_layout)

        # 保存按钮
        save_btn = QPushButton("保存分析结果")
        save_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE + "padding: 8px 20px; font-size: 13px; font-weight: bold;")
        save_btn.clicked.connect(self._save_analysis)
        save_btn.setMinimumHeight(40)
        analysis_layout.addWidget(save_btn)

        analysis_group.setLayout(analysis_layout)
        right_layout.addWidget(analysis_group)

        # 统计图表
        chart_group = QGroupBox("风险统计图表")
        chart_group.setStyleSheet("QGroupBox { font-weight: bold; border: 2px solid #9b59b6; border-radius: 5px; margin-top: 10px; padding-top: 10px; }")
        chart_layout = QVBoxLayout()
        chart_layout.setSpacing(12)

        # 风险等级分布图
        level_chart_label = QLabel("风险等级分布：")
        level_chart_label.setStyleSheet("font-size: 12px; font-weight: bold; color: #2c3e50;")
        chart_layout.addWidget(level_chart_label)
        
        self.level_chart_label = QLabel("点击下方按钮生成图表")
        self.level_chart_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.level_chart_label.setMinimumHeight(220)
        self.level_chart_label.setStyleSheet(
            "border: 2px solid #ecf0f1; border-radius: 5px; padding: 15px; background-color: #f9f9f9; font-size: 13px; color: #7f8c8d;"
        )
        chart_layout.addWidget(self.level_chart_label)

        # 风险维度分布图
        dimension_chart_label = QLabel("风险维度分布：")
        dimension_chart_label.setStyleSheet("font-size: 12px; font-weight: bold; color: #2c3e50;")
        chart_layout.addWidget(dimension_chart_label)
        
        self.dimension_chart_label = QLabel("点击下方按钮生成图表")
        self.dimension_chart_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.dimension_chart_label.setMinimumHeight(220)
        self.dimension_chart_label.setStyleSheet(
            "border: 2px solid #ecf0f1; border-radius: 5px; padding: 15px; background-color: #f9f9f9; font-size: 13px; color: #7f8c8d;"
        )
        chart_layout.addWidget(self.dimension_chart_label)

        # 生成图表按钮
        generate_charts_btn = QPushButton("生成图表")
        generate_charts_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE + "padding: 8px 20px; font-size: 13px; font-weight: bold;")
        generate_charts_btn.setMinimumHeight(40)
        generate_charts_btn.clicked.connect(self._generate_charts)
        chart_layout.addWidget(generate_charts_btn)

        chart_group.setLayout(chart_layout)
        right_layout.addWidget(chart_group)

        right_layout.addStretch()

        content_layout.addWidget(right_widget, stretch=3)

        main_layout.addWidget(content)
        self.setLayout(main_layout)

        # 加载项目列表
        self._load_projects()

    def _load_projects(self):
        """加载项目列表"""
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT id, name, organization FROM projects WHERE status != 'deleted'")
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
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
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
        if project_id:
            self._load_risks_from_project(project_id)
        else:
            self.risk_table.setRowCount(0)

    def _on_project_changed(self, index):
        """项目改变"""
        project_id = self.project_combo.currentData()
        self.current_project_id = project_id
        
        # 加载该项目的风险列表
        if project_id:
            self._load_risks_from_project(project_id)
        else:
            self.risk_table.setRowCount(0)

    def _load_risks_from_project(self, project_id):
        """从数据库加载项目的风险列表
        
        Args:
            project_id: 项目ID
        """
        # 重新加载时刷新阈值缓存（系统配置修改后无需重启生效）
        self._risk_thresholds_cache = None
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute('''
                SELECT r.id, r.risk_dimension, r.risk_category, r.risk_description,
                       ra.hazard_level, ra.likelihood, ra.risk_score, ra.risk_level
                FROM risks r
                LEFT JOIN risk_analysis ra ON r.id = ra.risk_id
                WHERE r.project_id = ?
                ORDER BY r.id
            ''', (project_id,))
            risks = cursor.fetchall()
            self.db._close_conn(conn)

            self.risk_table.setRowCount(len(risks))

            for row, risk in enumerate(risks):
                self.risk_table.setItem(row, 0, QTableWidgetItem(risk['risk_dimension'] or ''))
                self.risk_table.setItem(row, 1, QTableWidgetItem(risk['risk_category'] or ''))
                self.risk_table.setItem(row, 2, QTableWidgetItem(risk['risk_description'] or ''))
                self.risk_table.setItem(row, 3, QTableWidgetItem(str(risk['hazard_level'] or 1)))
                self.risk_table.setItem(row, 4, QTableWidgetItem(str(risk['likelihood'] or 1)))

                # 计算风险得分和等级
                hazard = risk['hazard_level'] or 1
                likelihood = risk['likelihood'] or 1
                score, level = self._calculate_risk_score(hazard, likelihood)

                score_item = QTableWidgetItem(str(score))
                score_item.setFlags(score_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.risk_table.setItem(row, 5, score_item)

                level_item = QTableWidgetItem(ReportUtil.get_risk_level_name(level))
                level_item.setBackground(ChartUtil._get_level_color(level))
                level_item.setFlags(level_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.risk_table.setItem(row, 6, level_item)

        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            QMessageBox.warning(self, "错误", f"加载风险列表失败: {e}")

    def _init_sample_data(self):
        """初始化示例数据"""
        sample_risks = [
            {
                'dimension': '数据安全管理',
                'category': '制度缺失',
                'description': '缺乏完善的数据安全管理制度',
                'hazard': 4,
                'likelihood': 3,
                'score': 70.0,
                'level': 'high'
            },
            {
                'dimension': '数据安全技术',
                'category': '访问控制不严',
                'description': '系统访问控制策略不够严格',
                'hazard': 3,
                'likelihood': 4,
                'score': 70.0,
                'level': 'high'
            },
            {
                'dimension': '个人信息保护',
                'category': '告知同意不规范',
                'description': '个人信息收集前的告知同意流程不规范',
                'hazard': 3,
                'likelihood': 2,
                'score': 50.0,
                'level': 'medium'
            },
            {
                'dimension': '数据处理活动',
                'category': '数据备份不及时',
                'description': '重要数据备份周期过长',
                'hazard': 2,
                'likelihood': 3,
                'score': 50.0,
                'level': 'medium'
            },
            {
                'dimension': '数据安全管理',
                'category': '培训不足',
                'description': '员工数据安全意识培训不足',
                'hazard': 2,
                'likelihood': 2,
                'score': 40.0,
                'level': 'low'
            }
        ]

        self.risk_table.setRowCount(len(sample_risks))

        for row, risk in enumerate(sample_risks):
            self.risk_table.setItem(row, 0, QTableWidgetItem(risk['dimension']))
            self.risk_table.setItem(row, 1, QTableWidgetItem(risk['category']))
            self.risk_table.setItem(row, 2, QTableWidgetItem(risk['description']))
            self.risk_table.setItem(row, 3, QTableWidgetItem(str(risk['hazard'])))
            self.risk_table.setItem(row, 4, QTableWidgetItem(str(risk['likelihood'])))

            score_item = QTableWidgetItem(str(risk['score']))
            score_item.setFlags(score_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            self.risk_table.setItem(row, 5, score_item)

            level_item = QTableWidgetItem(ReportUtil.get_risk_level_name(risk['level']))
            level_item.setBackground(ChartUtil._get_level_color(risk['level']))
            level_item.setFlags(level_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            self.risk_table.setItem(row, 6, level_item)

    def _on_risk_selected(self, item):
        """风险选择事件

        Args:
            item: 表格项
        """
        row = item.row()

        # 更新当前风险标签
        dimension = self.risk_table.item(row, 0).text()
        category = self.risk_table.item(row, 1).text()
        self.current_risk_label.setText(f"{dimension} - {category}")

        # 设置危害程度和发生可能性
        hazard = int(self.risk_table.item(row, 3).text())
        likelihood = int(self.risk_table.item(row, 4).text())
        self.hazard_spinbox.setValue(hazard)
        self.likelihood_spinbox.setValue(likelihood)

        # 显示风险等级
        level_text = self.risk_table.item(row, 6).text()
        self.risk_level_label.setText(f"风险等级：{level_text}")

    def _on_table_item_changed(self, item):
        """表格单元格内容改变事件 - 自动计算风险得分和等级

        Args:
            item: 改变的表格项
        """
        row = item.row()
        col = item.column()

        # 只处理危害程度（列3）和可能性（列4）的改变
        if col not in (3, 4):
            return

        # 获取危害程度和可能性
        hazard_item = self.risk_table.item(row, 3)
        likelihood_item = self.risk_table.item(row, 4)

        if not hazard_item or not likelihood_item:
            return

        try:
            hazard = int(hazard_item.text().strip()) if hazard_item.text().strip() else 1
        except ValueError:
            hazard = 1
        try:
            likelihood = int(likelihood_item.text().strip()) if likelihood_item.text().strip() else 1
        except ValueError:
            likelihood = 1

        # 计算风险得分和等级
        score, level = self._calculate_risk_score(hazard, likelihood)

        # 更新风险得分（列5）
        score_item = QTableWidgetItem(str(score))
        score_item.setFlags(score_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        self.risk_table.setItem(row, 5, score_item)

        # 更新风险等级（列6）
        level_name = ReportUtil.get_risk_level_name(level)
        level_item = QTableWidgetItem(level_name)
        level_item.setBackground(ChartUtil._get_level_color(level))
        level_item.setFlags(level_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        self.risk_table.setItem(row, 6, level_item)

        # 如果当前选中的是这一行，同步更新右侧面板
        if self.risk_table.currentRow() == row:
            self.risk_level_label.setText(f"{level_name} (得分：{score})")
            high_t, medium_t = self._get_risk_thresholds()
            if score >= high_t:
                color, bg_color = "#e74c3c", "#fadbd8"
            elif score >= medium_t:
                color, bg_color = "#f39c12", "#fdebd0"
            else:
                color, bg_color = "#27ae60", "#d5f5e3"
            self.risk_level_label.setStyleSheet(
                f"font-weight: bold; font-size: 14px; color: {color}; "
                f"padding: 5px 10px; background-color: {bg_color}; border-radius: 3px;"
            )

    def _get_risk_thresholds(self):
        """获取当前风险等级阈值（来自系统配置，惰性加载）

        Returns:
            tuple: (高风险阈值, 中风险阈值)
        """
        if self._risk_thresholds_cache is None:
            self._risk_thresholds_cache = load_thresholds(self.db)
        return self._risk_thresholds_cache

    def _calculate_risk_score(self, hazard, likelihood):
        """计算风险得分和等级（统一委托 risk_engine，乘积法 1-25 分制）

        Args:
            hazard: 危害程度（1-5）
            likelihood: 发生可能性（1-5）

        Returns:
            (得分, 等级)，等级取值 'high'/'medium'/'low'
        """
        high_t, medium_t = self._get_risk_thresholds()
        return assess_risk(hazard, likelihood, high_t, medium_t)

    def _batch_analyze(self):
        """批量分析 - 根据每行已有的危害程度和可能性计算风险得分"""
        try:
            for row in range(self.risk_table.rowCount()):
                # 从表格中读取每行已有的危害程度和可能性
                hazard_item = self.risk_table.item(row, 3)
                likelihood_item = self.risk_table.item(row, 4)
                
                if hazard_item and likelihood_item:
                    try:
                        hazard = int(hazard_item.text())
                        likelihood = int(likelihood_item.text())
                    except ValueError:
                        hazard = 1
                        likelihood = 1
                else:
                    hazard = 1
                    likelihood = 1
                
                score, level = self._calculate_risk_score(hazard, likelihood)

                self.risk_table.setItem(row, 3, QTableWidgetItem(str(hazard)))
                self.risk_table.setItem(row, 4, QTableWidgetItem(str(likelihood)))

                score_item = QTableWidgetItem(str(score))
                score_item.setFlags(score_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.risk_table.setItem(row, 5, score_item)

                level_item = QTableWidgetItem(ReportUtil.get_risk_level_name(level))
                level_item.setBackground(ChartUtil._get_level_color(level))
                level_item.setFlags(level_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.risk_table.setItem(row, 6, level_item)

            QMessageBox.information(self, "成功", "批量分析完成")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"批量分析失败：{str(e)}")

    def _update_risk_level(self):
        """根据危害程度和可能性更新风险等级（统一委托 risk_engine）"""
        hazard = self.hazard_spinbox.value()
        likelihood = self.likelihood_spinbox.value()
        score, level = self._calculate_risk_score(hazard, likelihood)

        if level == 'high':
            color = "#e74c3c"
            bg_color = "#fadbd8"
        elif level == 'medium':
            color = "#f39c12"
            bg_color = "#fdebd0"
        else:
            color = "#27ae60"
            bg_color = "#d5f5e3"

        level_name = ReportUtil.get_risk_level_name(level)
        self.risk_level_label.setText(f"{level_name} (得分：{score})")
        self.risk_level_label.setStyleSheet(
            f"font-weight: bold; font-size: 14px; color: {color}; "
            f"padding: 5px 10px; background-color: {bg_color}; border-radius: 3px;"
        )

    def _save_analysis(self):
        """保存分析结果"""
        # 保存前刷新阈值缓存（与最新系统配置保持一致）
        self._risk_thresholds_cache = None
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目！")
            return

        if self.risk_table.rowCount() == 0:
            QMessageBox.warning(self, "提示", "风险列表为空，无法保存！")
            return

        try:
            # 获取用户ID
            user_id = None
            if self.current_user:
                user_id = self.current_user.get('id') if isinstance(self.current_user, dict) else getattr(self.current_user, 'id', None)

            conn = self.db._get_connection()
            cursor = conn.cursor()

            saved_count = 0
            for row in range(self.risk_table.rowCount()):
                # 获取风险ID（如果已存在）
                risk_dimension_item = self.risk_table.item(row, 0)
                risk_category_item = self.risk_table.item(row, 1)
                risk_description_item = self.risk_table.item(row, 2)
                hazard_item = self.risk_table.item(row, 3)
                likelihood_item = self.risk_table.item(row, 4)
                score_item = self.risk_table.item(row, 5)
                level_item = self.risk_table.item(row, 6)

                # 跳过空行
                if not all([risk_dimension_item, risk_category_item, risk_description_item,
                            hazard_item, likelihood_item, score_item, level_item]):
                    continue

                risk_dimension = risk_dimension_item.text().strip()
                risk_category = risk_category_item.text().strip()
                risk_description = risk_description_item.text().strip()

                # 安全解析数值，空值使用默认值
                try:
                    hazard = int(hazard_item.text().strip()) if hazard_item.text().strip() else 1
                except ValueError:
                    hazard = 1
                try:
                    likelihood = int(likelihood_item.text().strip()) if likelihood_item.text().strip() else 1
                except ValueError:
                    likelihood = 1
                try:
                    score = float(score_item.text().strip()) if score_item.text().strip() else 0.0
                except ValueError:
                    score = 0.0

                level_text = level_item.text().strip()

                # 跳过无效行
                if not risk_dimension or not risk_category:
                    continue
                
                # 转换风险等级
                level_map = {'高': 'high', '中': 'medium', '低': 'low'}
                level = level_map.get(level_text, 'low')

                # 查找风险ID
                cursor.execute('''
                    SELECT id FROM risks 
                    WHERE project_id = ? AND risk_dimension = ? AND risk_category = ? AND risk_description = ?
                ''', (self.current_project_id, risk_dimension, risk_category, risk_description))
                risk_row = cursor.fetchone()
                
                if risk_row:
                    risk_id = risk_row['id']
                    
                    # 更新或插入风险分析结果
                    cursor.execute('''
                        INSERT OR REPLACE INTO risk_analysis
                        (risk_id, hazard_level, likelihood, risk_score, risk_level, analyzed_by)
                        VALUES (?, ?, ?, ?, ?, ?)
                    ''', (risk_id, hazard, likelihood, score, level, user_id))
                    saved_count += 1

            conn.commit()
            self.db._close_conn(conn)

            QMessageBox.information(self, "成功", f"已保存 {saved_count} 条风险分析结果！")

        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            QMessageBox.critical(self, "错误", f"保存分析结果失败：{str(e)}")

    def _generate_charts(self):
        """生成图表"""
        try:
            # 统计风险等级分布
            level_counts = {'high': 0, 'medium': 0, 'low': 0}
            dimension_counts = {}

            for row in range(self.risk_table.rowCount()):
                dimension = self.risk_table.item(row, 0).text()
                level_text = self.risk_table.item(row, 6).text()

                # 统计等级
                if level_text == '高':
                    level_counts['high'] += 1
                elif level_text == '中':
                    level_counts['medium'] += 1
                else:
                    level_counts['low'] += 1

                # 统计维度
                if dimension not in dimension_counts:
                    dimension_counts[dimension] = 0
                dimension_counts[dimension] += 1

            # 生成风险等级分布图
            buf_level = ChartUtil.create_risk_level_pie_chart(level_counts)
            if buf_level:
                buf_level.seek(0)
                img_level = Image.open(buf_level)
                pixmap_level = self._pil_to_pixmap(img_level)
                self.level_chart_label.setPixmap(pixmap_level.scaled(
                    self.level_chart_label.size(),
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation
                ))

            # 生成风险维度分布图
            buf_dimension = ChartUtil.create_risk_dimension_bar_chart(dimension_counts)
            if buf_dimension:
                buf_dimension.seek(0)
                img_dimension = Image.open(buf_dimension)
                pixmap_dimension = self._pil_to_pixmap(img_dimension)
                self.dimension_chart_label.setPixmap(pixmap_dimension.scaled(
                    self.dimension_chart_label.size(),
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation
                ))

            QMessageBox.information(self, "成功", "图表生成成功")

        except Exception as e:
            QMessageBox.critical(self, "错误", f"图表生成失败：{str(e)}")

    def _pil_to_pixmap(self, pil_image):
        """将PIL图像转换为QPixmap

        Args:
            pil_image: PIL图像对象

        Returns:
            QPixmap对象
        """
        from PyQt6.QtGui import QPixmap

        # 保存为临时文件
        import tempfile
        with tempfile.NamedTemporaryFile(suffix='.png', delete=False) as tmp:
            pil_image.save(tmp.name, 'PNG')
            pixmap = QPixmap(tmp.name)

        return pixmap


# 扩展ChartUtil以支持静态方法
def _get_level_color(level):
    """获取风险等级对应的颜色

    Args:
        level: 风险等级（high/medium/low）

    Returns:
        颜色
    """
    colors = {
        'high': '#FF4444',
        'medium': '#FFA500',
        'low': '#4CAF50'
    }
    from PyQt6.QtGui import QColor
    return QColor(colors.get(level, '#CCCCCC'))

# 添加静态方法到ChartUtil
ChartUtil._get_level_color = staticmethod(_get_level_color)