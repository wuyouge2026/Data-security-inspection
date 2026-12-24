"""
单机版数据安全风险评估软件 - 风险处置模块（统一样式版）
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTabWidget,
    QTextEdit, QLineEdit, QComboBox, QPushButton,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QMessageBox, QDialog, QDialogButtonBox, QDateEdit, QScrollArea
)
from PyQt6.QtCore import Qt, QDate
from PyQt6.QtGui import QFont
from . import ui_styles as styles


def _level_display(level):
    """等级显示：标准五级中文名直接返回，旧英文键映射为中文"""
    if level in ('重大', '高', '中', '低', '轻微'):
        return level
    return {'high': '高', 'medium': '中', 'low': '低'}.get(level, '未评估')


class RiskDisposalWidget(QWidget):
    """风险处置组件"""

    def __init__(self, db_manager, current_user, parent=None):
        super().__init__(parent)

        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None
        self.risks_data = []
        self.current_page = 1
        self.items_per_page = 10

        self._init_ui()
        self._load_projects()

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

        title = QLabel("风险处置")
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

        refresh_btn = QPushButton("刷新列表")
        refresh_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        refresh_btn.clicked.connect(self._refresh_risks)
        header_layout.addWidget(refresh_btn)

        main_layout.addWidget(header)

        self._init_tabs(main_layout)

        self.setLayout(main_layout)

    def _init_tabs(self, main_layout):
        """初始化标签页"""
        self.tab_widget = QTabWidget()
        self.tab_widget.setStyleSheet(styles.TAB_STYLE)
        
        # 风险列表页面
        self.risk_tab = QWidget()
        self.risk_tab_layout = QVBoxLayout()
        self.risk_tab_layout.setSpacing(15)
        self.risk_tab_layout.setContentsMargins(20, 20, 20, 20)
        
        list_label = QLabel("已识别的风险")
        list_label.setFont(QFont("Microsoft YaHei", 12, QFont.Weight.Bold))
        list_label.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        self.risk_tab_layout.addWidget(list_label)
        
        self.risk_table = QTableWidget()
        self.risk_table.setColumnCount(6)
        self.risk_table.setHorizontalHeaderLabels([
            "风险维度", "风险类别", "风险等级", "访谈内容", "处置状态", "处置措施"
        ])
        self.risk_table.setStyleSheet(styles.TABLE_STYLE)
        header = self.risk_table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.risk_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.risk_table.itemClicked.connect(self._on_risk_selected)
        self.risk_tab_layout.addWidget(self.risk_table)
        
        # 分页控件
        pagination_layout = QHBoxLayout()
        pagination_layout.addStretch()
        
        self.prev_btn = QPushButton("上一页")
        self.prev_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.prev_btn.clicked.connect(self._prev_page)
        pagination_layout.addWidget(self.prev_btn)
        
        self.page_label = QLabel(f"第 {self.current_page} 页 / 共 1 页")
        self.page_label.setStyleSheet("font-weight: bold; padding: 0 15px;")
        pagination_layout.addWidget(self.page_label)
        
        self.next_btn = QPushButton("下一页")
        self.next_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.next_btn.clicked.connect(self._next_page)
        pagination_layout.addWidget(self.next_btn)
        
        pagination_layout.addStretch()
        self.risk_tab_layout.addLayout(pagination_layout)
        
        self.risk_tab.setLayout(self.risk_tab_layout)
        self.tab_widget.addTab(self.risk_tab, "已识别的风险")
        
        # 处置建议页面
        self.disposal_tab = QWidget()
        disposal_tab_scroll = QScrollArea()
        disposal_tab_scroll.setWidgetResizable(True)
        disposal_tab_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        
        disposal_tab_content = QWidget()
        self.disposal_tab_layout = QVBoxLayout()
        self.disposal_tab_layout.setSpacing(15)
        self.disposal_tab_layout.setContentsMargins(20, 20, 20, 20)
        
        form_label = QLabel("处置建议")
        form_label.setFont(QFont("Microsoft YaHei", 12, QFont.Weight.Bold))
        form_label.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        self.disposal_tab_layout.addWidget(form_label)
        
        # 风险基本信息
        risk_info_group = QWidget()
        risk_info_group.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-radius: 8px; padding: 15px;")
        risk_info_layout = QVBoxLayout(risk_info_group)
        risk_info_layout.setSpacing(8)
        
        risk_info_title = QLabel("风险基本信息")
        risk_info_title.setFont(QFont("Microsoft YaHei", 11, QFont.Weight.Bold))
        risk_info_title.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        risk_info_layout.addWidget(risk_info_title)
        
        self.risk_dimension_label = QLabel("风险维度：")
        self.risk_dimension_label.setStyleSheet(f"color: {styles.COLORS['text_secondary']};")
        risk_info_layout.addWidget(self.risk_dimension_label)
        
        self.risk_category_label = QLabel("风险类别：")
        self.risk_category_label.setStyleSheet(f"color: {styles.COLORS['text_secondary']};")
        risk_info_layout.addWidget(self.risk_category_label)
        
        self.risk_level_label = QLabel("风险等级：")
        self.risk_level_label.setStyleSheet(f"color: {styles.COLORS['text_secondary']};")
        risk_info_layout.addWidget(self.risk_level_label)
        
        self.risk_description_label = QLabel("风险描述：")
        self.risk_description_label.setStyleSheet(f"color: {styles.COLORS['text_secondary']};")
        risk_info_layout.addWidget(self.risk_description_label)
        
        self.disposal_tab_layout.addWidget(risk_info_group)
        
        # 访谈内容
        interview_group = QWidget()
        interview_group.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-radius: 8px; padding: 15px;")
        interview_layout = QVBoxLayout(interview_group)
        interview_layout.setSpacing(8)
        
        interview_title = QLabel("访谈内容")
        interview_title.setFont(QFont("Microsoft YaHei", 11, QFont.Weight.Bold))
        interview_title.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        interview_layout.addWidget(interview_title)
        
        self.interview_content_edit = QTextEdit()
        self.interview_content_edit.setReadOnly(True)
        self.interview_content_edit.setMinimumHeight(200)  # 增加高度
        self.interview_content_edit.setPlaceholderText("请先在\"已识别的风险\"页面中选择一条风险")
        self.interview_content_edit.setStyleSheet(styles.TEXT_EDIT_STYLE)
        interview_layout.addWidget(self.interview_content_edit)
        
        self.disposal_tab_layout.addWidget(interview_group)
        
        form_group = QWidget()
        form_group.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-radius: 8px; padding: 15px;")
        form_layout = QVBoxLayout(form_group)
        form_layout.setSpacing(10)
        
        measures_label = QLabel("整改措施 *")
        measures_label.setStyleSheet(f"color: {styles.COLORS['text_secondary']};")
        form_layout.addWidget(measures_label)
        
        self.measures_edit = QTextEdit()
        self.measures_edit.setMinimumHeight(80)
        self.measures_edit.setPlaceholderText("请详细描述整改措施")
        self.measures_edit.setStyleSheet(styles.TEXT_EDIT_STYLE)
        form_layout.addWidget(self.measures_edit)
        
        row_layout = QHBoxLayout()
        row_layout.setSpacing(10)
        
        priority_label = QLabel("优先级:")
        self.priority_combo = QComboBox()
        self.priority_combo.addItems(["请选择", "高", "中", "低"])
        self.priority_combo.setStyleSheet(styles.COMBO_STYLE)
        row_layout.addWidget(priority_label)
        row_layout.addWidget(self.priority_combo)
        
        person_label = QLabel("负责人:")
        self.person_edit = QLineEdit()
        self.person_edit.setPlaceholderText("请输入负责人")
        self.person_edit.setStyleSheet(styles.LINE_EDIT_STYLE)
        row_layout.addWidget(person_label)
        row_layout.addWidget(self.person_edit)
        
        deadline_label = QLabel("完成期限:")
        self.deadline_edit = QDateEdit()
        self.deadline_edit.setCalendarPopup(True)
        self.deadline_edit.setDate(QDate.currentDate())
        self.deadline_edit.setStyleSheet(styles.DATE_EDIT_STYLE)
        row_layout.addWidget(deadline_label)
        row_layout.addWidget(self.deadline_edit)
        
        row_layout.addStretch()
        form_layout.addLayout(row_layout)
        
        status_layout = QHBoxLayout()
        status_layout.addWidget(QLabel("完成状态:"))
        self.status_combo = QComboBox()
        self.status_combo.addItems(["待处理", "处理中", "已完成"])
        self.status_combo.setStyleSheet(styles.COMBO_STYLE)
        status_layout.addWidget(self.status_combo)

        recheck_label = QLabel("处置后等级复评:")
        self.recheck_combo = QComboBox()
        self.recheck_combo.addItems(["未复评", "重大", "高", "中", "低", "轻微"])
        self.recheck_combo.setStyleSheet(styles.COMBO_STYLE)
        status_layout.addWidget(recheck_label)
        status_layout.addWidget(self.recheck_combo)
        status_layout.addStretch()
        form_layout.addLayout(status_layout)

        residual_label = QLabel("残余风险说明（处置后预判的有效性与残余风险，10.3）")
        residual_label.setStyleSheet(f"color: {styles.COLORS['text_secondary']};")
        form_layout.addWidget(residual_label)
        self.residual_edit = QTextEdit()
        self.residual_edit.setMinimumHeight(60)
        self.residual_edit.setPlaceholderText(
            "如：整改后残余风险降至“低”，已具备审计与监控措施；无次生风险"
        )
        self.residual_edit.setStyleSheet(styles.TEXT_EDIT_STYLE)
        form_layout.addWidget(self.residual_edit)
        
        button_layout = QHBoxLayout()
        save_btn = QPushButton("保存处置建议")
        save_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        save_btn.clicked.connect(self._save_disposal)
        button_layout.addWidget(save_btn)
        button_layout.addStretch()
        form_layout.addLayout(button_layout)
        
        self.disposal_tab_layout.addWidget(form_group)
        self.disposal_tab_layout.addStretch()
        
        disposal_tab_content.setLayout(self.disposal_tab_layout)
        disposal_tab_scroll.setWidget(disposal_tab_content)
        
        disposal_tab_main_layout = QVBoxLayout()
        disposal_tab_main_layout.setContentsMargins(0, 0, 0, 0)
        disposal_tab_main_layout.addWidget(disposal_tab_scroll)
        self.disposal_tab.setLayout(disposal_tab_main_layout)
        self.tab_widget.addTab(self.disposal_tab, "处置建议")
        
        main_layout.addWidget(self.tab_widget)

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
            self.current_page = 1
            self._refresh_risks()
        else:
            self.risk_table.setRowCount(0)
            self.risks_data = []

    def _on_project_changed(self, index):
        """项目改变"""
        project_id = self.project_combo.currentData()
        self.current_project_id = project_id
        
        if project_id:
            self.current_page = 1
            self._refresh_risks()
        else:
            self.risk_table.setRowCount(0)
            self.risks_data = []
            self._update_page_label()
            self.interview_content_edit.clear()
            self.measures_edit.clear()
            self.person_edit.clear()
            self.risk_dimension_label.setText("风险维度：")
            self.risk_category_label.setText("风险类别：")
            self.risk_level_label.setText("风险等级：")
            self.risk_description_label.setText("风险描述：")
            self.residual_edit.clear()
            self.recheck_combo.setCurrentIndex(0)

    def _get_total_pages(self):
        """计算总页数"""
        if not self.risks_data:
            return 1
        return (len(self.risks_data) + self.items_per_page - 1) // self.items_per_page

    def _update_page_label(self):
        """更新页码标签"""
        total_pages = self._get_total_pages()
        self.page_label.setText(f"第 {self.current_page} 页 / 共 {total_pages} 页")
        
        # 更新按钮状态
        self.prev_btn.setEnabled(self.current_page > 1)
        self.next_btn.setEnabled(self.current_page < total_pages)

    def _prev_page(self):
        """上一页"""
        if self.current_page > 1:
            self.current_page -= 1
            self._display_current_page()

    def _next_page(self):
        """下一页"""
        total_pages = self._get_total_pages()
        if self.current_page < total_pages:
            self.current_page += 1
            self._display_current_page()

    def _display_current_page(self):
        """显示当前页的数据"""
        start_idx = (self.current_page - 1) * self.items_per_page
        end_idx = start_idx + self.items_per_page
        page_data = self.risks_data[start_idx:end_idx]
        
        # 填充表格
        self.risk_table.setRowCount(len(page_data))
        
        level_map = {'high': '高', 'medium': '中', 'low': '低'}
        status_map = {'pending': '待处理', 'in_progress': '处理中', 'completed': '已完成'}
        
        for row, risk in enumerate(page_data):
            # 风险维度
            dimension = risk['risk_dimension'] or '未分类'
            self.risk_table.setItem(row, 0, QTableWidgetItem(dimension))
            
            # 风险类别
            category = risk['risk_category'] or '未分类'
            self.risk_table.setItem(row, 1, QTableWidgetItem(category))
            
            # 风险等级
            level_display = level_map.get(risk['risk_level'], '未知')
            self.risk_table.setItem(row, 2, QTableWidgetItem(level_display))
            
            # 访谈内容
            interview_content = risk.get('interview_content') or '暂无'
            self.risk_table.setItem(row, 3, QTableWidgetItem(interview_content))
            
            # 处置状态
            status_display = status_map.get(risk['completion_status'], '待处理')
            self.risk_table.setItem(row, 4, QTableWidgetItem(status_display))
            
            # 处置措施
            measures = risk['disposal_measures'] or '暂无'
            self.risk_table.setItem(row, 5, QTableWidgetItem(measures))
        
        self._update_page_label()

    def _refresh_risks(self):
        """刷新风险列表"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目！")
            return

        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()

            # 查询风险列表及其分析结果、处置建议和访谈内容
            cursor.execute('''
                SELECT r.id, r.risk_dimension, r.risk_category, r.risk_description,
                       ra.risk_level, rd.disposal_measures, rd.completion_status,
                       rd.priority, rd.responsible_person, rd.deadline,
                       ii.major_category, ii.content, ii.assessment_object,
                       rd.residual_risk, rd.recheck_level
                FROM risks r
                LEFT JOIN risk_analysis ra ON r.id = ra.risk_id
                LEFT JOIN risk_disposal rd ON r.id = rd.risk_id
                LEFT JOIN interview_results ires ON ires.project_id = r.project_id
                    AND ires.result IN ('不符合', '部分符合')
                LEFT JOIN interview_items ii ON ires.item_id = ii.id
                    AND ii.assessment_object IN ('系统', '企业')
                    AND (
                        (r.risk_dimension = '数据安全管理' AND ii.major_category LIKE '%数据安全管理%')
                        OR (r.risk_dimension = '数据处理活动' AND ii.major_category LIKE '%数据处理活动%')
                        OR (r.risk_dimension = '数据安全技术' AND ii.major_category LIKE '%数据安全技术%')
                        OR (r.risk_dimension = '个人信息保护' AND ii.major_category LIKE '%个人信息保护%')
                    )
                WHERE r.project_id = ?
                ORDER BY r.id, ii.major_category, ii.id
            ''', (self.current_project_id,))
            
            risks_data = cursor.fetchall()
            self.db._close_conn(conn)
            
            # 按风险ID分组处理访谈内容
            risk_map = {}
            for row in risks_data:
                risk_id = row[0]
                if risk_id not in risk_map:
                    risk_map[risk_id] = {
                        'id': row[0],
                        'risk_dimension': row[1],
                        'risk_category': row[2],
                        'risk_description': row[3],
                        'risk_level': row[4],
                        'disposal_measures': row[5],
                        'completion_status': row[6],
                        'priority': row[7],
                        'responsible_person': row[8],
                        'deadline': row[9],
                        'residual_risk': row[13],
                        'recheck_level': row[14],
                        'interview_items': []
                    }
                
                # 添加访谈内容
                # row[10] = major_category, row[11] = content, row[12] = assessment_object
                if row[10] and row[11] and row[12] in ('系统', '企业'):
                    risk_map[risk_id]['interview_items'].append({
                        'major_category': row[10],
                        'content': row[11]
                    })
            
            # 构建最终的风险数据列表，包含编号的访谈内容
            self.risks_data = []
            for risk_id, risk_info in risk_map.items():
                # 按评估大项分组并编号
                major_categories = {}
                for item in risk_info['interview_items']:
                    major = item['major_category']
                    if major not in major_categories:
                        major_categories[major] = []
                    major_categories[major].append(item['content'])
                
                # 生成编号的访谈内容
                numbered_content = []
                
                # 定义评估大项的排序顺序
                major_order = ['数据安全管理', '数据处理活动', '数据安全技术', '个人信息保护']
                
                # 按自定义顺序排序评估大项
                sorted_majors = []
                for major in major_order:
                    if major in major_categories:
                        sorted_majors.append((major, major_categories[major]))
                # 添加其他可能的评估大项
                for major, contents in major_categories.items():
                    if major not in [m[0] for m in sorted_majors]:
                        sorted_majors.append((major, contents))
                
                # 为每个评估大项和评估内容生成编号
                for major_idx, (major, contents) in enumerate(sorted_majors, 1):
                    # 添加评估大项，使用一级编号
                    numbered_content.append(f"{major_idx}. {major}")
                    
                    # 为每个评估内容生成二级编号
                    for content_idx, content in enumerate(contents, 1):
                        numbered_content.append(f"   {major_idx}.{content_idx}. {content}")
                
                # 合并为单个字符串
                interview_content = '\n'.join(numbered_content) if numbered_content else None
                
                # 添加到结果列表
                risk_info['interview_content'] = interview_content
                self.risks_data.append(risk_info)
            
            self.current_page = 1
            self._display_current_page()

        except Exception as e:
            QMessageBox.critical(self, "错误", f"加载风险列表失败：{str(e)}")

    def _on_risk_selected(self, item):
        """风险选择事件

        Args:
            item: 表格项
        """
        row = item.row()
        
        # 计算在原始数据中的索引
        start_idx = (self.current_page - 1) * self.items_per_page
        actual_row = start_idx + row
        
        if actual_row < 0 or actual_row >= len(self.risks_data):
            return
        
        risk = self.risks_data[actual_row]
        
        # 更新风险基本信息
        self.risk_dimension_label.setText(f"风险维度：{risk['risk_dimension'] or '未分类'}")
        self.risk_category_label.setText(f"风险类别：{risk['risk_category'] or '未分类'}")
        self.risk_level_label.setText(f"风险等级：{_level_display(risk['risk_level'])}")
        self.risk_description_label.setText(f"风险描述：{risk['risk_description'] or '暂无'}")
        
        # 更新访谈内容并自适应高度（完整展示当前内容）
        interview_content = risk.get('interview_content') or '暂无相关访谈内容'
        self.interview_content_edit.setPlainText(interview_content)
        self._autofit_interview_content()
        
        # 显示已有处置措施
        self.measures_edit.setPlainText(risk['disposal_measures'] or '')
        
        # 优先级
        priority = risk['priority'] or '中'
        priority_index = self.priority_combo.findText(priority)
        if priority_index >= 0:
            self.priority_combo.setCurrentIndex(priority_index)
        
        # 负责人
        self.person_edit.setText(risk['responsible_person'] or '')
        
        # 期限
        if risk['deadline']:
            from PyQt6.QtCore import QDate
            deadline_date = QDate.fromString(risk['deadline'], "yyyy-MM-dd")
            self.deadline_edit.setDate(deadline_date)
        
        # 完成状态
        status_map = {'pending': '待处理', 'in_progress': '处理中', 'completed': '已完成'}
        status_display = status_map.get(risk['completion_status'], '待处理')
        status_index = self.status_combo.findText(status_display)
        if status_index >= 0:
            self.status_combo.setCurrentIndex(status_index)

        # 残余风险与处置后复评（10.3）
        self.residual_edit.setPlainText(risk.get('residual_risk') or '')
        recheck = risk.get('recheck_level') or '未复评'
        recheck_index = self.recheck_combo.findText(recheck)
        self.recheck_combo.setCurrentIndex(recheck_index if recheck_index >= 0 else 0)

        # 自动切换到处置建议标签页
        self.tab_widget.setCurrentIndex(1)

    def _autofit_interview_content(self):
        """访谈内容只读框按内容自适应高度（120~420px，超出则框内滚动）。"""
        edit = self.interview_content_edit
        try:
            vw = max(edit.viewport().width() - 8, 200)
            doc = edit.document()
            doc.setTextWidth(vw)
            h = int(doc.size().height()) + 16
            edit.setFixedHeight(min(max(h, 120), 420))
        except Exception:
            pass

    def resizeEvent(self, event):
        """窗口尺寸变化时重算访谈内容框高度（视口宽变→换行变→高度变）。"""
        super().resizeEvent(event)
        if hasattr(self, "interview_content_edit") and self.interview_content_edit.isVisible():
            self._autofit_interview_content()

    def _save_disposal(self):
        """保存处置建议"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目！")
            return

        current_row = self.risk_table.currentRow()
        if current_row < 0:
            QMessageBox.warning(self, "提示", "请先选择要处置的风险")
            return

        if not self.measures_edit.toPlainText().strip():
            QMessageBox.warning(self, "提示", "请输入整改措施")
            return

        priority_text = self.priority_combo.currentText()
        if priority_text == "请选择":
            QMessageBox.warning(self, "提示", "请选择优先级")
            return

        # 计算在原始数据中的索引
        start_idx = (self.current_page - 1) * self.items_per_page
        actual_row = start_idx + current_row
        risk = self.risks_data[actual_row]
        risk_id = risk['id']

        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()

            # 转换状态
            status_map = {'待处理': 'pending', '处理中': 'in_progress', '已完成': 'completed'}
            completion_status = status_map.get(self.status_combo.currentText(), 'pending')

            # 插入或更新风险处置建议（含残余风险分析与处置后复评）
            cursor.execute('''
                INSERT OR REPLACE INTO risk_disposal
                (risk_id, disposal_measures, priority, responsible_person, deadline, completion_status,
                 residual_risk, recheck_level)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                risk_id,
                self.measures_edit.toPlainText().strip(),
                self.priority_combo.currentText(),
                self.person_edit.text().strip(),
                self.deadline_edit.date().toString("yyyy-MM-dd"),
                completion_status,
                self.residual_edit.toPlainText().strip(),
                self.recheck_combo.currentText() if self.recheck_combo.currentText() != '未复评' else None
            ))

            conn.commit()
            self.db._close_conn(conn)

            # 更新内存中的数据
            # 需要重新查询以获取更新后的数据
            self._refresh_risks()

            QMessageBox.information(self, "成功", "处置建议已保存")

        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            QMessageBox.critical(self, "错误", f"保存处置建议失败：{str(e)}")