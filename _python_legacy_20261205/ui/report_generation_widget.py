"""
单机版数据安全风险评估软件 - 报告生成模块（统一样式版）
"""

from PyQt6.QtCore import QUrl, Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QImage, QTextDocument
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QMessageBox, QFileDialog,
    QComboBox, QTextEdit, QProgressBar, QScrollArea, QCheckBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QAbstractItemView, QInputDialog, QLineEdit
)
import logging
from datetime import datetime
from . import ui_styles as styles

logger = logging.getLogger("dsra.ui.report")

# 导入报告模板
import sys
import os

def _get_base_dir():
    """获取程序运行目录（兼容 PyInstaller 打包）"""
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    else:
        return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_base_dir = _get_base_dir()
if _base_dir not in sys.path:
    sys.path.append(_base_dir)
def _level_display(level):
    """风险等级显示：标准五级中文名直接返回，旧英文键映射为中文（历史数据兼容）"""
    if level in ('重大', '高', '中', '低', '轻微'):
        return level
    return {'high': '高', 'medium': '中', 'low': '低'}.get(level, '未评估')


from report_templates.data_security_report_template import (
    REPORT_INFO,
    ASSESSMENT_BASIS,
    TABLE_OF_CONTENTS,
    DISCLAIMER,
    BASIC_INFO,
    ASSESSMENT_OVERVIEW,
    ASSESSMENT_SCHEDULE,
    ASSESSMENT_CONCLUSION,
)


class ReportGenerationWidget(QWidget):
    """报告生成组件"""

    def __init__(self, db_manager, current_user, parent=None):
        """初始化报告生成组件

        Args:
            db_manager: 数据库管理器
            current_user: 当前用户
            parent: 父部件
        """
        super().__init__(parent)

        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None
        self.report_data = {}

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

        title = QLabel("报告生成")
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

        main_layout.addWidget(header)

        # 内容区域
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(styles.SCROLL_STYLE)

        container = QWidget()
        layout = QVBoxLayout()
        layout.setSpacing(15)
        layout.setContentsMargins(20, 20, 20, 20)

        # 报告配置
        config_group = QWidget()
        config_group.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-radius: 8px; padding: 15px;")
        config_layout = QVBoxLayout(config_group)

        config_label = QLabel("报告配置")
        config_label.setFont(QFont("Microsoft YaHei", 12, QFont.Weight.Bold))
        config_label.setStyleSheet(f"color: {styles.COLORS['text_primary']}; padding-bottom: 10px;")
        config_layout.addWidget(config_label)

        row1_layout = QHBoxLayout()
        # O21-可读性：DLP 屏幕水印场景下加粗标签提高辨识度
        self._fmt_label = QLabel("报告格式:")
        self._fmt_label.setStyleSheet(
            f"font-weight: bold; color: {styles.COLORS['text_primary']};")
        row1_layout.addWidget(self._fmt_label)
        self.format_combo = QComboBox()
        self.format_combo.addItems(["Word文档 (.docx)", "PDF文档 (.pdf)", "Excel 表格 (.xlsx)"])
        self.format_combo.setStyleSheet(styles.COMBO_STYLE)
        row1_layout.addWidget(self.format_combo)
        row1_layout.addStretch()
        config_layout.addLayout(row1_layout)

        row2_layout = QHBoxLayout()
        self._name_label = QLabel("报告名称:")
        self._name_label.setStyleSheet(
            f"font-weight: bold; color: {styles.COLORS['text_primary']};")
        row2_layout.addWidget(self._name_label)
        self.report_name_label = QLabel(f"网络数据安全风险评估报告_{datetime.now().strftime('%Y%m%d')}")
        self.report_name_label.setStyleSheet(f"font-weight: bold; color: {styles.COLORS['primary']};")
        row2_layout.addWidget(self.report_name_label)
        row2_layout.addStretch()
        config_layout.addLayout(row2_layout)

        row3_layout = QHBoxLayout()
        self._tpl_label = QLabel("报告模板:")
        self._tpl_label.setStyleSheet(
            f"font-weight: bold; color: {styles.COLORS['text_primary']};")
        row3_layout.addWidget(self._tpl_label)
        self._tpl_value = QLabel("标准模板 (符合GB/T45577-2025标准)")
        self._tpl_value.setStyleSheet(
            f"color: {styles.COLORS['text_primary']};")
        row3_layout.addWidget(self._tpl_value)
        row3_layout.addStretch()
        config_layout.addLayout(row3_layout)

        row4_layout = QHBoxLayout()
        self.important_report_check = QCheckBox("重要数据处理者报送模式（10.1：自动增补重要数据处理、出境专项等报送内容）")
        self.important_report_check.setStyleSheet(
            f"color: {styles.COLORS['text_primary']}; font-size: 13px;"
        )
        row4_layout.addWidget(self.important_report_check)
        row4_layout.addStretch()
        config_layout.addLayout(row4_layout)

        layout.addWidget(config_group)

        # 预览区域
        preview_group = QWidget()
        preview_group.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-radius: 8px; padding: 15px;")
        preview_layout = QVBoxLayout(preview_group)

        preview_label = QLabel("报告预览")
        preview_label.setFont(QFont("Microsoft YaHei", 12, QFont.Weight.Bold))
        preview_label.setStyleSheet(f"color: {styles.COLORS['text_primary']}; padding-bottom: 10px;")
        preview_layout.addWidget(preview_label)

        self.preview_text = QTextEdit()
        self.preview_text.setReadOnly(True)
        self.preview_text.setMinimumHeight(200)
        self._important_check_project_id = None
        self.preview_text.setHtml(f"""
        <div style="text-align: center; padding: 40px 0;">
            <h2 style="color: {styles.COLORS['text_primary']}; font-family: 'Microsoft YaHei';">网络数据安全风险评估报告</h2>
            <p style="color: {styles.COLORS['text_muted']};">请选择项目后点击"更新预览"查看报告内容</p>
        </div>
        """)
        preview_layout.addWidget(self.preview_text)

        layout.addWidget(preview_group)

        # 报告历史（整改 A5：每次导出写入历史，双击可打开文件）
        history_group = QWidget()
        history_group.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-radius: 8px; padding: 15px;")
        history_layout = QVBoxLayout(history_group)

        history_head = QHBoxLayout()
        history_label = QLabel("报告历史")
        history_label.setFont(QFont("Microsoft YaHei", 12, QFont.Weight.Bold))
        history_label.setStyleSheet(f"color: {styles.COLORS['text_primary']}; padding-bottom: 10px;")
        history_head.addWidget(history_label)
        history_head.addStretch()
        self.history_count_label = QLabel("共 0 份")
        self.history_count_label.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        history_head.addWidget(self.history_count_label)
        history_layout.addLayout(history_head)

        self.history_table = QTableWidget(0, 4)
        self.history_table.setHorizontalHeaderLabels(["生成时间", "版本", "文件路径", "生成人"])
        self.history_table.verticalHeader().setVisible(False)
        self.history_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.history_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.history_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.history_table.setMaximumHeight(150)
        self.history_table.cellDoubleClicked.connect(self._open_history_file)
        history_layout.addWidget(self.history_table)

        history_tip = QLabel("双击历史记录可打开对应报告文件")
        history_tip.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 11px;")
        history_layout.addWidget(history_tip)
        layout.addWidget(history_group)

        # 进度条
        progress_widget = QWidget()
        progress_widget.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-radius: 8px; padding: 15px;")
        progress_layout = QHBoxLayout(progress_widget)
        progress_layout.addWidget(QLabel("生成进度:"))
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        progress_layout.addWidget(self.progress_bar)
        layout.addWidget(progress_widget)

        # 按钮（P4：操作按钮统一右对齐）
        button_layout = QHBoxLayout()
        button_layout.addStretch()

        self.preview_btn = QPushButton("更新预览")
        self.preview_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.preview_btn.clicked.connect(self._update_preview)
        button_layout.addWidget(self.preview_btn)

        self.generate_btn = QPushButton("生成报告")
        self.generate_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.generate_btn.clicked.connect(self._generate_report)
        button_layout.addWidget(self.generate_btn)

        self.export_btn = QPushButton("导出报告")
        self.export_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.export_btn.clicked.connect(self._export_report)
        button_layout.addWidget(self.export_btn)

        layout.addLayout(button_layout)

        # 说明
        note = QLabel(
            "<b>说明：</b><br>"
            "1. 报告将自动填充已完成的所有模块数据<br>"
            "2. 支持Word和PDF两种格式导出<br>"
            "3. 报告模板符合GB/T45577-2025标准要求<br>"
            "4. 导出前请确认所有信息填写完整"
        )
        note.setWordWrap(True)
        note.setStyleSheet(
            f"background-color: {styles.COLORS['info_light']}; "
            f"border: 1px solid #BAE6FD; border-radius: 6px; padding: 10px;"
        )
        layout.addWidget(note)

        layout.addStretch()

        # 彻底修复（窄卡片/文字硬裁切根因）：恢复与其余页面一致的 QScrollArea 接线。
        # 此前 scroll/container 创建后未接线（孤児控件），页面直接把内容布局上屏，
        # 宽度传播依赖 QStackedWidget 的 resize 时序——在懒加载（O3）特定创建时序下
        # 卡片退化为 sizeHint 宽度（~600px）并硬裁切内容（每一行右边界相同）。
        # widgetResizable 强制容器=视口宽度，卡片恒全宽；同时恢复页面纵向滚动。
        container.setLayout(layout)
        scroll.setWidget(container)
        main_layout.addWidget(scroll)
        self.setLayout(main_layout)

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
        self._update_report_name()
        self._load_report_history()

    def _update_project_display(self):
        self._sync_project_combo()
        self._update_report_name()

    def _update_report_name(self):
        if not self.current_project_id:
            self.report_name_label.setText(f"网络数据安全风险评估报告_{datetime.now().strftime('%Y%m%d')}")
            return

        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT name FROM projects WHERE id = ?", (self.current_project_id,))
            project = cursor.fetchone()
            self.db._close_conn(conn)

            if project:
                report_name = f"{project['name']}_数据安全风险评估报告_{datetime.now().strftime('%Y%m%d')}"
                self.report_name_label.setText(report_name)
        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            logger.warning("更新报告名称失败：%s", e)

    def _on_project_changed(self, index):
        """项目改变"""
        project_id = self.project_combo.currentData()
        self.current_project_id = project_id

        # 整改 A5：随项目刷新报告历史
        self._load_report_history()

        if project_id:
            # 更新报告名称
            self._update_report_name()

    def _normalize_report_data(self):
        """将报告数据中的 None 文本字段统一转换为空字符串

        SQLite 查询结果中的 NULL 直接写入 python-docx 单元格或 reportlab 段落
        会触发 TypeError（P2 回归用例 test_report_export.py 发现）。
        数值/ID 字段保留 None，避免影响统计与算术逻辑。
        """
        keep_none_keys = {
            'id', 'project_id', 'result_id', 'user_id', 'item_id', 'uploaded_by',
            'hazard_level', 'likelihood', 'risk_score', 'file_size',
        }

        def clean(d):
            for k, v in d.items():
                if v is None and k not in keep_none_keys:
                    d[k] = ''

        for value in self.report_data.values():
            if isinstance(value, dict):
                clean(value)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        clean(item)

    def _load_report_data(self):
        """加载报告数据

        整改 O2：后台导出线程期间 _report_data_frozen=True，直接复用主线程
        已冻结的数据快照，不触碰任何控件（线程安全）。
        """
        if getattr(self, "_report_data_frozen", False):
            return True
        if not self.current_project_id:
            return False

        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()

            # 加载项目基本信息
            cursor.execute('''
                SELECT * FROM projects WHERE id = ?
            ''', (self.current_project_id,))
            project = cursor.fetchone()

            if not project:
                return False

            self.report_data['project'] = dict(project)

            # 报送模式开关：项目变化时按项目标记重置（用户可手动覆盖）
            if self._important_check_project_id != self.current_project_id:
                self.important_report_check.setChecked(
                    bool(self.report_data['project'].get('involves_important_data'))
                )
                self._important_check_project_id = self.current_project_id

            # 加载评估团队成员
            cursor.execute('''
                SELECT * FROM assessment_team WHERE project_id = ?
            ''', (self.current_project_id,))
            team_members = cursor.fetchall()
            self.report_data['team_members'] = [dict(m) for m in team_members]

            # 加载业务系统信息
            cursor.execute('''
                SELECT * FROM business_systems WHERE project_id = ?
            ''', (self.current_project_id,))
            business_systems = cursor.fetchall()
            self.report_data['business_systems'] = [dict(s) for s in business_systems]

            # 加载数据分类分级信息
            cursor.execute('''
                SELECT * FROM data_classification WHERE project_id = ?
            ''', (self.current_project_id,))
            data_classification = cursor.fetchall()
            self.report_data['data_classification'] = [dict(d) for d in data_classification]

            # 加载数据处理活动信息
            cursor.execute('''
                SELECT * FROM data_activities WHERE project_id = ?
            ''', (self.current_project_id,))
            data_activities = cursor.fetchall()
            self.report_data['data_activities'] = [dict(a) for a in data_activities]

            # 加载安全防护措施信息
            cursor.execute('''
                SELECT * FROM security_measures WHERE project_id = ?
            ''', (self.current_project_id,))
            security_measures = cursor.fetchall()
            self.report_data['security_measures'] = [dict(m) for m in security_measures]

            # 加载安全事件信息
            cursor.execute('''
                SELECT * FROM security_incidents WHERE project_id = ?
            ''', (self.current_project_id,))
            security_incidents = cursor.fetchall()
            self.report_data['security_incidents'] = [dict(i) for i in security_incidents]

            # 加载调研访谈结果
            cursor.execute('''
                SELECT ir.*, ii.major_category, ii.sub_category, ii.content,
                       ii.assessment_object, ii.risk_description
                FROM interview_results ir
                LEFT JOIN interview_items ii ON ir.item_id = ii.id
                WHERE ir.project_id = ?
            ''', (self.current_project_id,))
            interview_results_rows = cursor.fetchall()
            # 转换为字典列表，并处理 None 值
            interview_results = []
            for r in interview_results_rows:
                row_dict = dict(r)
                # 处理可能为 None 的字段
                for key in ['major_category', 'sub_category', 'content', 'assessment_object', 'risk_description', 'notes', 'result']:
                    if row_dict.get(key) is None:
                        row_dict[key] = ''
                interview_results.append(row_dict)
            self.report_data['interview_results'] = interview_results

            # 加载数据资产调研数据
            self._load_data_asset_data(cursor)

            # 统计访谈评估结果
            interview_stats = {'符合': 0, '部分符合': 0, '不符合': 0, '不适用': 0, 'total': len(interview_results)}
            for result in interview_results:
                res = result.get('result', '不适用') or '不适用'
                if res in interview_stats:
                    interview_stats[res] += 1
            self.report_data['interview_stats'] = interview_stats

            # 加载风险列表及分析结果和处置建议
            self._load_risk_data(cursor)

            # 加载访谈评估结果统计
            self.report_data['interview_stats'] = interview_stats

            # 统一空值归一化，防止导出崩溃
            self._normalize_report_data()
            return True
        except Exception as e:
            logger.warning("加载报告数据失败：%s", e)
            return False
        finally:
            self.db._close_conn(conn)

    def _load_data_asset_data(self, cursor):
        """加载数据资产调研数据
        
        Args:
            cursor: 数据库游标
        """
        # 定义数据资产表映射（key: 内部键名, name: 显示名称, table: 数据库表名）
        asset_tables = [
            ('structured', '结构化数据清单', 'data_asset_structured'),
            ('unstructured', '非结构化数据清单', 'data_asset_unstructured'),
            ('business_mapping', '业务信息映射清单', 'data_asset_business_mapping'),
            ('assignment', '数据赋值清单', 'data_asset_assignment'),
            ('processing_scene', '数据处理活动场景清单', 'data_asset_processing_scene'),
            ('flow', '应用系统数据流向清单', 'data_asset_flow'),
            ('security_measures', '已有安全措施清单', 'data_asset_security_measures'),
        ]
        
        for key, name, table in asset_tables:
            # 验证表名是否在允许的表列表中
            allowed_tables = [t[2] for t in asset_tables]
            if table not in allowed_tables:
                logger.warning("非法表名 '%s'，跳过查询", table)
                continue
            
            cursor.execute(f'''
                SELECT * FROM {table} WHERE project_id = ?
            ''', (self.current_project_id,))
            data = cursor.fetchall()
            self.report_data[f'data_asset_{key}'] = [dict(d) for d in data]

    def _load_risk_data(self, cursor):
        """加载风险数据
        
        Args:
            cursor: 数据库游标
        """
        try:
            cursor.execute('''
                SELECT r.*, ra.risk_level, ra.hazard_level, ra.likelihood, ra.risk_score,
                       rd.disposal_measures, rd.priority, rd.responsible_person, 
                       rd.deadline, rd.completion_status
                FROM risks r
                LEFT JOIN risk_analysis ra ON r.id = ra.risk_id
                LEFT JOIN risk_disposal rd ON r.id = rd.risk_id
                WHERE r.project_id = ?
            ''', (self.current_project_id,))
            risks = cursor.fetchall()
            # 转换为字典列表
            risks = [dict(r) for r in risks]
            self.report_data['risks'] = risks

            # 统计风险数量（标准五级：重大/高→high，中→medium，低/轻微→low）
            risk_stats = {'high': 0, 'medium': 0, 'low': 0, 'total': len(risks)}
            for risk in risks:
                level = risk.get('risk_level')
                if level in ('重大', '高', 'high'):
                    risk_stats['high'] += 1
                elif level in ('中', 'medium'):
                    risk_stats['medium'] += 1
                elif level in ('低', '轻微', 'low'):
                    risk_stats['low'] += 1
            self.report_data['risk_stats'] = risk_stats

            # 按风险维度统计
            risk_by_dimension = {}
            for risk in risks:
                dim = risk.get('risk_dimension', '未分类')
                if dim not in risk_by_dimension:
                    risk_by_dimension[dim] = []
                risk_by_dimension[dim].append(risk)
            self.report_data['risk_by_dimension'] = risk_by_dimension

            return True
        except Exception as e:
            logger.warning("加载风险数据失败：%s", e)
            return False

    def _generate_report_content(self):
        """生成报告内容"""
        if not self.report_data.get('project'):
            return "<p style='color: red;'>请先选择项目并加载数据</p>"

        project = self.report_data['project']
        team_members = self.report_data.get('team_members', [])
        risks = self.report_data.get('risks', [])
        stats = self.report_data.get('risk_stats', {})
        interview_results = self.report_data.get('interview_results', [])
        interview_stats = self.report_data.get('interview_stats', {})

        # 风险等级显示（标准五级中文名，兼容旧英文键）
        level_map = {'high': '高', 'medium': '中', 'low': '低', None: '未评估'}
        status_map = {'pending': '待处理', 'in_progress': '处理中', 'completed': '已完成', None: '未处置'}

        # 使用模板中的报告标题和评估依据
        report_title = REPORT_INFO['report_title']
        assessment_basis = ASSESSMENT_BASIS
        
        # 预先计算 project 字段，避免在 HTML 中使用 Python 表达式
        proj_name = project.get('name', '')
        proj_org = project.get('organization', '')
        proj_id = project.get('id', 'N/A')
        proj_industry = project.get('industry', '')
        proj_officer = project.get('data_security_officer', '')
        proj_start = project.get('assessment_start_date', '—')
        proj_end = project.get('assessment_end_date', '—')
        proj_code = project.get('organization_code', '')
        proj_type = project.get('organization_type', '')
        proj_date = datetime.now().strftime('%Y年%m月%d日')
        proj_report_id = f"{proj_id}-{datetime.now().strftime('%Y%m%d')}"
        
        html_content = f"""
        <style>
        body {{ font-family: 'Microsoft YaHei', '微软雅黑', sans-serif; font-size: 10.5pt; line-height: 1.6; }}
        h1, h2, h3 {{ font-family: 'Microsoft YaHei', '微软雅黑', sans-serif; }}
        h2 {{ font-size: 14pt; margin-top: 20px; font-weight: bold; }}
        h3 {{ font-size: 12pt; margin-top: 15px; }}
        p {{ font-size: 10.5pt; text-align: justify; }}
        table {{ font-family: 'Microsoft YaHei', '微软雅黑', sans-serif; font-size: 10pt; border-collapse: collapse; }}
        th, td {{ font-size: 10pt; padding: 6px 8px; border: 1px solid {styles.COLORS['text_secondary']}; }}
        th {{ background-color: {styles.COLORS['subtle']}; font-weight: bold; color: {styles.COLORS['text_primary']}; }}
        .cover-page {{ text-align: center; padding-top: 120px; page-break-after: always; }}
        .cover-title {{ font-family: 'Microsoft YaHei', '微软雅黑', sans-serif; font-size: 14pt; font-weight: bold; margin-bottom: 60px; color: {styles.COLORS['primary_pressed']}; }}
        .cover-subtitle {{ font-size: 16px; color: {styles.COLORS['text_secondary']}; margin-bottom: 20px; }}
        .cover-info {{ font-size: 14px; color: {styles.COLORS['text_primary']}; margin-top: 80px; line-height: 2.2; }}
        .cover-info td {{ padding: 5px 15px; text-align: left; }}
        .toc-page {{ page-break-after: always; }}
        .toc-title {{ font-family: 'Microsoft YaHei', '微软雅黑', sans-serif; font-size: 14pt; font-weight: bold; text-align: center; margin-bottom: 40px; }}
        .toc-item {{ display: flex; justify-content: space-between; padding: 6px 0; font-size: 10.5pt; border-bottom: 1px dotted {styles.COLORS['border_strong']}; }}
        .toc-item span:first-child {{ flex: 1; }}
        .toc-item span:last-child {{ width: 40px; text-align: right; }}
        </style>


        <!-- ========== 报告封面 ========== -->
        <div class="cover-page">
            <div class="cover-title">{report_title}</div>
            <div class="cover-subtitle">
                <p style="font-size: 18px; margin-bottom: 10px;">项目名称：{proj_name}</p>
                <p>评估单位：{proj_org}</p>
            </div>
            <table style="margin: 80px auto 0; font-size: 14px; border: none;">
                <tr><td style="text-align: right; padding-right: 15px;">报告编号：</td><td style="text-align: left;">{proj_report_id}</td></tr>
                <tr><td style="text-align: right; padding-right: 15px;">编制日期：</td><td style="text-align: left;">{proj_date}</td></tr>
                <tr><td style="text-align: right; padding-right: 15px;">评估周期：</td><td style="text-align: left;">{proj_start} 至 {proj_end}</td></tr>
                <tr><td style="text-align: right; padding-right: 15px;">所属行业：</td><td style="text-align: left;">{proj_industry}</td></tr>
                <tr><td style="text-align: right; padding-right: 15px;">数据安全负责人：</td><td style="text-align: left;">{proj_officer}</td></tr>
            </table>
            <div style="margin-top: 100px; font-size: 13px; color: {styles.COLORS['text_muted']};">
                <p>本报告符合 GB/T 45577-2025《数据安全技术 数据安全风险评估方法》标准要求</p>
                <p>机密 · 仅限授权使用</p>
            </div>
        </div>

        <!-- ========== 目录 ========== -->
        <div class="toc-page">
            <div class="toc-title">目 录</div>
            <div class="toc-item"><span>报告封面</span><span>I</span></div>
            <div class="toc-item"><span>目录</span><span>II</span></div>
            <div class="toc-item"><span>声明</span><span>III</span></div>
            <div class="toc-item"><span>基本信息表</span><span>IV</span></div>
            <div class="toc-item"><span>1 评估概述</span><span>1</span></div>
            <div class="toc-item"><span>2 评估工作开展情况</span><span>2</span></div>
            <div class="toc-item"><span>3 网络数据和网络数据处理活动识别</span><span>3</span></div>
            <div class="toc-item"><span>4 网络数据安全风险识别</span><span>4</span></div>
            <div class="toc-item"><span>5 安全事件情况</span><span>5</span></div>
            <div class="toc-item"><span>6 关键业务和供应链网络安全情况</span><span>6</span></div>
            <div class="toc-item"><span>7 风险分析与评价</span><span>7</span></div>
            <div class="toc-item"><span>8 风险处置建议</span><span>8</span></div>
            <div class="toc-item"><span>9 评估结论</span><span>9</span></div>
            <div class="toc-item"><span>10 签字确认</span><span>10</span></div>
        </div>

        <!-- ========== 声明 ========== -->
        <div style="page-break-before: always;">
        <h2>声明</h2>
        <p style="text-align: justify; text-indent: 2em;">{DISCLAIMER['content']}</p>
        <p style="text-align: right;">{DISCLAIMER['organization']}</p>
        <hr>

        <div style="page-break-before: always;">
        <h2>基本信息表</h2>
        <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
            <tr><td style="width: 20%; background-color: #F2F4F8;">评估项目名称</td><td style="width: 30%;">{proj_name}</td>
                <td style="width: 20%; background-color: #F2F4F8;">评估单位</td><td style="width: 30%;">{proj_org}</td></tr>
            <tr><td style="background-color: #F2F4F8;">统一社会信用代码</td><td>{proj_code}</td>
                <td style="background-color: #F2F4F8;">单位类型</td><td>{proj_type}</td></tr>
            <tr><td style="background-color: #F2F4F8;">所属行业</td><td>{proj_industry}</td>
                <td style="background-color: #F2F4F8;">数据安全负责人</td><td>{proj_officer}</td></tr>
            <tr><td style="background-color: #F2F4F8;">评估开始日期</td><td>{proj_start}</td>
                <td style="background-color: #F2F4F8;">评估结束日期</td><td>{proj_end}</td></tr>
        </table>

        <div style="page-break-before: always;">
        <div style="page-break-before: always;">
        <h2>1 评估概述</h2>
        <h3>1.1 评估目的</h3>
        <p style="text-align: justify; text-indent: 2em;">{ASSESSMENT_OVERVIEW['purpose']}</p>

        <h3>1.2 评估依据</h3>
        <p>本次评估依据以下法律法规和标准规范进行：</p>
        <ul>
        """
        
        # 添加评估依据
        for basis in assessment_basis:
            html_content += f"            <li>{basis}</li>\n"
        
        html_content += """
        </ul>

        <h3>1.3 评估对象和范围</h3>
        <p>本次评估对象为被评估单位的数据安全状况，评估范围包括：</p>
        <ul>
        """
        
        # 添加评估范围
        for scope in ASSESSMENT_OVERVIEW['scope']:
            html_content += f"            <li>{scope}</li>\n"
        
        html_content += """
        </ul>

        <h3>1.4 评估结论概要</h3>
        <p>本次评估共识别风险 <b>{total}</b> 项，其中高风险 <b>{high}</b> 项、中风险 <b>{medium}</b> 项、低风险 <b>{low}</b> 项。
        主要风险集中在数据安全管理、数据处理活动、数据安全技术和个人信息保护四个维度。</p>
        """.format(
            total=stats.get('total', 0),
            high=stats.get('high', 0),
            medium=stats.get('medium', 0),
            low=stats.get('low', 0)
        )

        # 2 评估工作开展情况
        html_content += """
        <div style="page-break-before: always;">
        <h2>2 评估工作开展情况</h2>
        <h3>2.1 评估准备阶段</h3>
        <p style="text-align: justify; text-indent: 2em;">在评估准备阶段，主要开展了以下工作：</p>
        <ul>
        """
        
        for activity in ASSESSMENT_SCHEDULE['phases'][0]['activities']:
            html_content += f"            <li>{activity}</li>\n"
        
        html_content += """
        </ul>
        
        <h3>2.2 信息调研阶段</h3>
        <p style="text-align: justify; text-indent: 2em;">在信息调研阶段，主要开展了以下工作：</p>
        <ul>
        """
        
        for activity in ASSESSMENT_SCHEDULE['phases'][1]['activities']:
            html_content += f"            <li>{activity}</li>\n"
        
        html_content += """
        </ul>
        
        <h3>2.3 风险识别阶段</h3>
        <p style="text-align: justify; text-indent: 2em;">在风险识别阶段，主要开展了以下工作：</p>
        <ul>
        """
        
        for activity in ASSESSMENT_SCHEDULE['phases'][2]['activities']:
            html_content += f"            <li>{activity}</li>\n"
        
        html_content += """
        </ul>
        
        <h3>2.4 风险分析与评价阶段</h3>
        <p style="text-align: justify; text-indent: 2em;">在风险分析与评价阶段，主要开展了以下工作：</p>
        <ul>
        """
        
        for activity in ASSESSMENT_SCHEDULE['phases'][3]['activities']:
            html_content += f"            <li>{activity}</li>\n"
        
        html_content += """
        </ul>
        
        <h3>2.5 评估总结阶段</h3>
        <p style="text-align: justify; text-indent: 2em;">在评估总结阶段，主要开展了以下工作：</p>
        <ul>
        """
        
        for activity in ASSESSMENT_SCHEDULE['phases'][4]['activities']:
            html_content += f"            <li>{activity}</li>\n"
        
        html_content += """
        </ul>

        <h3>2.6 评估工具和环境情况</h3>
        <p style="text-align: justify; text-indent: 2em;">本次评估使用单机版数据安全风险评估软件开展调研访谈、风险识别、风险分析与评价及报告编制；评估环境为离线单机环境，未接入被评估方生产网络；技术测试（如开展）依据测试方案在授权范围内实施并留存记录。</p>

        <div style="page-break-before: always;">
        <h2>3 网络数据和网络数据处理活动识别</h2>
        <h3>3.1 业务系统情况</h3>
        """
        business_systems = self.report_data.get('business_systems', [])
        if business_systems:
            html_content += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>序号</th><th>系统名称</th><th>系统类型</th><th>业务功能</th>
                    <th>数据类型</th><th>用户规模</th><th>部署方式</th>
                </tr>
            """
            for idx, system in enumerate(business_systems, 1):
                html_content += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{system.get('name', '')}</td>
                    <td>{system.get('system_type', '')}</td>
                    <td>{system.get('business_function', '')}</td>
                    <td>{system.get('data_types', '')}</td>
                    <td>{system.get('user_scale', '')}</td>
                    <td>{system.get('deployment_mode', '')}</td>
                </tr>
                """
            html_content += "</table>"
        else:
            html_content += "<p>暂无业务系统信息</p>"

        # 3.2 数据分类分级情况
        html_content += """
        <h3>3.2 数据分类分级情况</h3>
        """
        data_classification = self.report_data.get('data_classification', [])
        if data_classification:
            html_content += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>序号</th><th>数据名称</th><th>数据类型</th><th>数据级别</th>
                    <th>数据量</th><th>涉及业务</th><th>涉及系统</th><th>处理活动</th>
                </tr>
            """
            for idx, data in enumerate(data_classification, 1):
                html_content += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{data.get('data_name', '')}</td>
                    <td>{data.get('data_type', '')}</td>
                    <td>{data.get('data_level', '')}</td>
                    <td>{data.get('data_volume', '')}</td>
                    <td>{data.get('involved_business', '')}</td>
                    <td>{data.get('involved_system', '')}</td>
                    <td>{data.get('processing_activities', '')}</td>
                </tr>
                """
            html_content += "</table>"
        else:
            html_content += "<p>暂无数据分类分级信息</p>"

        # 3.2.1 数据资产调研情况
        html_content += """
        <h3>3.2.1 数据资产调研情况</h3>
        """
        data_asset_structured = self.report_data.get('data_asset_structured', [])
        if data_asset_structured:
            html_content += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>序号</th><th>数据资产名称</th><th>数据资产类型</th><th>数据量级</th>
                    <th>存储位置</th><th>访问控制</th><th>备份策略</th><th>责任人</th>
                </tr>
            """
            for idx, data in enumerate(data_asset_structured, 1):
                html_content += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{data.get('asset_name', '')}</td>
                    <td>{data.get('asset_type', '')}</td>
                    <td>{data.get('data_scale', '')}</td>
                    <td>{data.get('storage_location', '')}</td>
                    <td>{data.get('access_control', '')}</td>
                    <td>{data.get('backup_strategy', '')}</td>
                    <td>{data.get('responsible_person', '')}</td>
                </tr>
                """
            html_content += "</table>"
        else:
            html_content += "<p>暂无结构化数据资产调研信息</p>"

        # 3.3 数据处理活动情况
        html_content += """
        <h3>3.3 数据处理活动情况</h3>
        """
        data_activities = self.report_data.get('data_activities', [])
        if data_activities:
            html_content += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>序号</th><th>活动类型</th><th>活动描述</th><th>涉及数据类型</th>
                    <th>处理目的</th><th>数据主体</th><th>安全措施</th>
                </tr>
            """
            for idx, activity in enumerate(data_activities, 1):
                html_content += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{activity.get('activity_type', '')}</td>
                    <td>{activity.get('activity_description', '')}</td>
                    <td>{activity.get('involved_data_types', '')}</td>
                    <td>{activity.get('processing_purpose', '')}</td>
                    <td>{activity.get('data_subject', '')}</td>
                    <td>{activity.get('security_measures', '')}</td>
                </tr>
                """
            html_content += "</table>"
        else:
            html_content += "<p>暂无数据处理活动信息</p>"

        # 3.4 安全防护措施情况
        html_content += """
        <h3>3.4 安全防护措施情况</h3>
        """
        security_measures = self.report_data.get('security_measures', [])
        if security_measures:
            html_content += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>序号</th><th>措施类别</th><th>措施名称</th><th>实施状态</th>
                    <th>实施范围</th><th>责任部门</th><th>有效性评估</th>
                </tr>
            """
            for idx, measure in enumerate(security_measures, 1):
                html_content += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{measure.get('measure_category', '')}</td>
                    <td>{measure.get('measure_name', '')}</td>
                    <td>{measure.get('implementation_status', '')}</td>
                    <td>{measure.get('implementation_scope', '')}</td>
                    <td>{measure.get('responsible_dept', '')}</td>
                    <td>{measure.get('effectiveness_evaluation', '')}</td>
                </tr>
                """
            html_content += "</table>"
        else:
            html_content += "<p>暂无安全防护措施信息</p>"

        # 3.x 数据流图（7.4，基于数据流向清单自动生成）
        html_content += self._build_data_flow_section_html()

        # 3.x 重要数据处理情况（10.1 报送专项，勾选报送模式时呈现）
        if getattr(self, "_important_report_snapshot", False):
            html_content += self._build_important_data_section_html()

        # 4 网络数据安全风险识别（通过调研访谈）
        html_content += """
        <div style="page-break-before: always;">
        <h2>4 网络数据安全风险识别</h2>
        <p>通过调研访谈，对数据安全管理、数据处理活动、数据安全技术、个人信息保护等方面进行了评估，评估结果统计如下：</p>
        """
        if interview_results:
            html_content += """
            <h3>4.1 访谈评估统计</h3>
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>评估结果</th><th>数量</th>
                </tr>
                <tr>
                    <td>符合</td><td style="text-align: center;">{compliant}</td>
                </tr>
                <tr>
                    <td>部分符合</td><td style="text-align: center;">{partial}</td>
                </tr>
                <tr>
                    <td>不符合</td><td style="text-align: center;">{non_compliant}</td>
                </tr>
                <tr>
                    <td>不适用</td><td style="text-align: center;">{not_applicable}</td>
                </tr>
            </table>
            """.format(
                compliant=interview_stats.get('符合', 0),
                partial=interview_stats.get('部分符合', 0),
                non_compliant=interview_stats.get('不符合', 0),
                not_applicable=interview_stats.get('不适用', 0)
            )

            # 按大项分类统计
            category_stats = {}
            for result in interview_results:
                major_cat = result.get('major_category', '未分类')
                if major_cat not in category_stats:
                    category_stats[major_cat] = {'符合': 0, '部分符合': 0, '不符合': 0, '不适用': 0}
                res = result.get('result', '不适用')
                if res in category_stats[major_cat]:
                    category_stats[major_cat][res] += 1

            html_content += """
            <h3>4.2 按评估大项统计</h3>
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>评估大项</th><th>符合</th><th>部分符合</th><th>不符合</th><th>不适用</th>
                </tr>
            """
            for cat, stats_dict in category_stats.items():
                html_content += f"""
                <tr>
                    <td>{cat}</td>
                    <td style="text-align: center;">{stats_dict.get('符合', 0)}</td>
                    <td style="text-align: center;">{stats_dict.get('部分符合', 0)}</td>
                    <td style="text-align: center;">{stats_dict.get('不符合', 0)}</td>
                    <td style="text-align: center;">{stats_dict.get('不适用', 0)}</td>
                </tr>
                """
            html_content += "</table>"

            # 不符合和部分符合的详细说明
            non_compliant_results = [r for r in interview_results if r.get('result') in ['不符合', '部分符合']]
            if non_compliant_results:
                html_content += """
                <h3>4.3 不符合/部分符合项详情</h3>
                <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                    <tr style="background-color: #F2F4F8;">
                        <th>序号</th><th>评估大项</th><th>评估子项</th><th>评估内容</th>
                        <th>评估结果</th><th>风险说明</th><th>备注</th>
                    </tr>
                """
                for idx, result in enumerate(non_compliant_results, 1):
                    html_content += f"""
                    <tr>
                        <td style="text-align: center;">{idx}</td>
                        <td>{result.get('major_category', '')}</td>
                        <td>{result.get('sub_category', '')}</td>
                        <td>{result.get('content', '')}</td>
                        <td style="text-align: center; color: {'red' if result.get('result') == '不符合' else 'orange'};">{result.get('result', '')}</td>
                        <td>{result.get('risk_description', '')}</td>
                        <td>{result.get('notes', '')}</td>
                    </tr>
                    """
                html_content += "</table>"
        else:
            html_content += "<p>暂无调研访谈记录</p>"

        # 4.x 重要数据处理与数据出境专项风险（10.1 e)，报送模式时呈现）
        if self.important_report_check.isChecked():
            html_content += self._build_important_risk_section_html()

        # 5 安全事件情况
        html_content += """
        <div style="page-break-before: always;">
        <h2>5 安全事件情况</h2>
        """
        security_incidents = self.report_data.get('security_incidents', [])
        if security_incidents:
            html_content += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>序号</th><th>事件名称</th><th>事件类型</th><th>事件级别</th>
                    <th>发生日期</th><th>涉及数据类型</th><th>处理结果</th>
                </tr>
            """
            for idx, incident in enumerate(security_incidents, 1):
                html_content += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{incident.get('incident_name', '')}</td>
                    <td>{incident.get('incident_type', '')}</td>
                    <td>{incident.get('incident_level', '')}</td>
                    <td>{incident.get('incident_date', '')}</td>
                    <td>{incident.get('affected_data_types', '')}</td>
                    <td>{incident.get('incident_result', '')}</td>
                </tr>
                """
            html_content += "</table>"
        else:
            html_content += "<p>暂无安全事件记录</p>"

        # 6 关键业务和供应链网络安全情况
        html_content += """
        <div style="page-break-before: always;">
        <h2>6 关键业务和供应链网络安全情况</h2>
        <p>暂无关键业务和供应链网络安全情况相关信息。</p>

        <div style="page-break-before: always;">
        <h2>7 风险分析与评价</h2>
        <h3>7.1 风险等级分布</h3>
        <p>本次评估共识别风险 <b>{total}</b> 项，其中：</p>
        <ul>
            <li>高风险：<b>{high}</b> 项</li>
            <li>中风险：<b>{medium}</b> 项</li>
            <li>低风险：<b>{low}</b> 项</li>
        </ul>

        <h3>7.2 风险维度分布</h3>
        <p>风险分布在以下四个维度：</p>
        <ul>
            <li>数据安全管理：{management} 项</li>
            <li>数据处理活动：{processing} 项</li>
            <li>数据安全技术：{technical} 项</li>
            <li>个人信息保护：{personal_info} 项</li>
        </ul>
        """.format(
            total=stats.get('total', 0),
            high=stats.get('high', 0),
            medium=stats.get('medium', 0),
            low=stats.get('low', 0),
            management=len(self.report_data.get('risk_by_dimension', {}).get('管理', [])),
            processing=len(self.report_data.get('risk_by_dimension', {}).get('处理', [])),
            technical=len(self.report_data.get('risk_by_dimension', {}).get('技术', [])),
            personal_info=len(self.report_data.get('risk_by_dimension', {}).get('个人信息', []))
        )

        # 7.3 风险详细列表
        risk_by_dimension = self.report_data.get('risk_by_dimension', {})
        if risk_by_dimension:
            html_content += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>风险维度</th><th>风险数量</th><th>高风险</th><th>中风险</th><th>低风险</th>
                </tr>
            """
            for dim, dim_risks in risk_by_dimension.items():
                high_count = sum(1 for r in dim_risks if r.get('risk_level') == 'high')
                medium_count = sum(1 for r in dim_risks if r.get('risk_level') == 'medium')
                low_count = sum(1 for r in dim_risks if r.get('risk_level') == 'low')
                html_content += f"""
                <tr>
                    <td>{dim}</td>
                    <td style="text-align: center;">{len(dim_risks)}</td>
                    <td style="text-align: center;">{high_count}</td>
                    <td style="text-align: center;">{medium_count}</td>
                    <td style="text-align: center;">{low_count}</td>
                </tr>
                """
            html_content += "</table>"

        html_content += """
        <h3>7.3 风险详细列表</h3>
        """
        if risks:
            html_content += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>序号</th><th>风险维度</th><th>风险类别</th><th>风险描述</th>
                    <th>风险等级</th><th>危害程度</th><th>可能性</th><th>风险分值</th><th>处置状态</th>
                </tr>
            """
            for idx, risk in enumerate(risks, 1):
                status_display = status_map.get(risk.get('completion_status'), '未处置')
                html_content += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{risk.get('risk_dimension', '')}</td>
                    <td>{risk.get('risk_category', '')}</td>
                    <td>{risk.get('risk_description', '')[:50]}...</td>
                    <td style="text-align: center;">{_level_display(risk.get('risk_level'))}</td>
                    <td style="text-align: center;">{risk.get('hazard_level', 'N/A')}</td>
                    <td style="text-align: center;">{risk.get('likelihood', 'N/A')}</td>
                    <td style="text-align: center;">{risk.get('risk_score', 'N/A')}</td>
                    <td style="text-align: center;">{status_display}</td>
                </tr>
                """
            html_content += "</table>"
        else:
            html_content += "<p>暂无风险记录</p>"

        # 8 风险处置建议
        html_content += """
        <div style="page-break-before: always;">
        <h2>8 风险处置建议</h2>
        <h3>8.1 综合处置建议</h3>
        <p>针对评估发现的风险，提出以下处置建议：</p>
        <ul>
        """
        for suggestion in ASSESSMENT_CONCLUSION['improvement_suggestions']:
            html_content += f"            <li>{suggestion}</li>\n"
        html_content += """
        </ul>

        <h3>8.2 风险详细处置措施</h3>
        """
        if risks:
            disposal_count = 0
            for idx, risk in enumerate(risks, 1):
                if risk.get('disposal_measures'):
                    disposal_count += 1
                    html_content += f"""
                    <h3>8.2.{disposal_count} {risk.get('risk_category', '风险 ' + str(idx))}</h3>
                    <p><b>风险描述：</b>{risk.get('risk_description', '')}</p>
                    <p><b>整改措施：</b>{risk.get('disposal_measures', '')}</p>
                    <p><b>负责人：</b>{risk.get('responsible_person', '未指定')} &nbsp;&nbsp;
                       <b>完成期限：</b>{risk.get('deadline', '未设定')} &nbsp;&nbsp;
                       <b>优先级：</b>{risk.get('priority', '中')}</p>
                    <hr style="border: none; border-top: 1px dashed #C9CDD1;">
                    """
            if disposal_count == 0:
                html_content += "<p>暂无风险处置措施</p>"
        else:
            html_content += "<p>暂无风险处置措施</p>"

        # 9 评估结论
        html_content += """
        <div style="page-break-before: always;">
        <h2>9 评估结论</h2>
        <h3>9.1 总体评价</h3>
        <p>综合评估结果，被评估单位在数据安全管理、数据处理活动、数据安全技术和个人信息保护等方面存在不同程度的风险。
        评估单位应高度重视数据安全风险，加快整改落实，持续完善数据安全管理体系。</p>

        <h3>9.2 主要发现</h3>
        <p>本次评估发现的主要问题包括：</p>
        <ul>
            <li>数据安全管理制度体系有待完善</li>
            <li>部分数据处理活动缺乏充分的安全保护措施</li>
            <li>数据安全技术防护措施需要加强</li>
            <li>个人信息保护机制需要进一步健全</li>
        </ul>

        <h3>9.3 改进建议</h3>
        <p>针对评估发现的问题，提出以下改进建议：</p>
        <ol>
            <li>建立完善的数据安全管理制度体系，明确数据安全责任</li>
            <li>加强数据安全技术防护措施，提升安全防护能力</li>
            <li>定期开展数据安全培训，提高全员安全意识</li>
            <li>建立数据安全事件应急响应机制，提升应急处置能力</li>
            <li>持续跟踪风险处置进度，确保整改措施落实到位</li>
            <li>定期开展数据安全风险评估，持续改进数据安全管理水平</li>
        </ol>

        <div style="page-break-before: always;">
        <h2>10 签字确认</h2>
        <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
            <tr style="background-color: #F2F4F8;">
                <th style="width: 25%;">角色</th>
                <th style="width: 25%;">姓名</th>
                <th style="width: 25%;">签字</th>
                <th style="width: 25%;">日期</th>
            </tr>
            <tr><td>评估组长</td><td></td><td></td><td></td></tr>
            <tr><td>数据安全负责人</td><td></td><td></td><td></td></tr>
            <tr><td>单位负责人</td><td></td><td></td><td></td></tr>
            <tr><td>审核人</td><td></td><td></td><td></td></tr>
        </table>
        """

        # 附录 A/B：数据安全风险源清单与风险清单（GB/T 45577-2025 表1/表5）
        html_content += self._build_risk_appendix_html(risks)

        return html_content

    def _get_flow_diagram_bytes(self):
        """取数据流图 PNG 字节：优先手工编辑画布布局，无则按流向清单自动布局"""
        saved = None
        try:
            saved = self.db.get_data_flow_diagram(self.current_project_id)
        except Exception:
            saved = None
        if saved and saved.get('nodes'):
            from ui.data_flow_editor import render_diagram_png
            return render_diagram_png(
                saved['nodes'], saved['edges'],
                title=saved.get('title') or '数据流图'
            )
        from utils import ChartUtil
        return ChartUtil.create_data_flow_diagram(
            self.report_data.get('data_asset_flow', []),
            title=f"数据流图 - {self.report_data.get('project', {}).get('name', '')}"
        )

    def _get_flow_diagram_resource(self):
        """生成数据流图并注册为预览文档图片资源，返回 img 引用键（无数据时返回 None）"""
        buf = self._get_flow_diagram_bytes()
        if buf is None:
            return None
        image = QImage.fromData(buf.getvalue())
        key = f"dataflow_{self.current_project_id}"
        self.preview_text.document().addResource(
            QTextDocument.ResourceType.ImageResource, QUrl(key), image
        )
        return key

    def _build_data_flow_section_html(self):
        """第 3 章数据流图小节（7.4：描述数据流转关系，绘制数据流图）"""
        section = """
        <h3>3.5 数据流图</h3>
        <p style="text-align: justify; text-indent: 2em;">
            依据应用系统数据流向清单自动绘制数据流图，描述数据流转各环节经过的相关方、
            信息系统及流转的数据类型。数据流转明细可在“调研访谈 → 数据资产调研 →
            应用系统数据流向清单”中维护，并随评估底稿另附。
        </p>
        """
        img_key = self._get_flow_diagram_resource()
        if img_key:
            section += (
                f'<p style="text-align: center;">'
                f'<img src="{img_key}" width="860">'
                f'</p>'
            )
        else:
            section += (
                '<p style="text-align: center; color: #ADADAD;">'
                '暂无数据流向记录，请在调研访谈模块维护数据流向清单后重新生成报告。'
                '</p>'
            )
        return section

    def _build_important_data_section_html(self):
        """第 3 章重要数据处理情况（10.1 a)/b)/d) 报送专项）"""
        dc = self.report_data.get('data_classification', [])
        important = [d for d in dc
                     if '重要' in (d.get('data_level') or '') or '核心' in (d.get('data_level') or '')]

        section = """
        <h3>3.6 重要数据处理情况（报送专项）</h3>
        <p style="text-align: justify; text-indent: 2em;">
            按 GB/T 45577-2025 10.1 要求，重要数据处理者报送的风险评估报告应说明处理重要数据的
            目的、种类、数量、方式、范围、存储期限、存储地点及开展数据处理活动的情况（不包括数据
            内容本身），以及提供、委托处理、共同处理重要数据的情况。下表为本次评估识别的重要/核心
            数据资产，<b>目的、方式、范围、存储期限、存储地点</b>等字段请在调研中补充完整后随附。
        </p>
        """
        if important:
            section += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>序号</th><th>数据名称</th><th>数据类型</th><th>数据级别</th>
                    <th>数据量</th><th>涉及业务</th><th>涉及系统</th><th>处理活动</th>
                </tr>
            """
            for idx, d in enumerate(important, 1):
                section += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{d.get('data_name', '')}</td>
                    <td>{d.get('data_type', '')}</td>
                    <td style="text-align: center;">{d.get('data_level', '')}</td>
                    <td>{d.get('data_volume', '')}</td>
                    <td>{d.get('involved_business', '')}</td>
                    <td>{d.get('involved_system', '')}</td>
                    <td>{d.get('processing_activities', '')}</td>
                </tr>
                """
            section += "</table>"
        else:
            section += (
                '<p style="color: #ADADAD;">暂未在数据分类分级调研中识别到重要/核心数据；'
                '如实际涉及，请在调研访谈中补充完善。</p>'
            )
        return section

    def _build_important_risk_section_html(self):
        """第 4 章重要数据处理与数据出境专项风险（10.1 e) 报送专项）"""
        risks = self.report_data.get('risks', [])
        special = [
            r for r in risks
            if '出境' in (r.get('related_activities') or '')
            or '出境' in (r.get('risk_type') or '')
            or any(k in (r.get('risk_category') or '') for k in ('出境', '委托处理', '共同处理', '提供'))
        ]

        section = """
        <h3>4.5 重要数据处理与数据出境专项风险（报送专项）</h3>
        <p style="text-align: justify; text-indent: 2em;">
            按 GB/T 45577-2025 10.1 e) 要求，单独列出提供、委托处理、共同处理重要数据的
            风险评估情况与网络数据出境情况。
        </p>
        """
        if special:
            section += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #F2F4F8;">
                    <th>序号</th><th>风险类型</th><th>风险类别</th><th>风险描述</th>
                    <th>涉及数据处理活动</th><th>当前防护措施</th>
                </tr>
            """
            for idx, r in enumerate(special, 1):
                section += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{r.get('risk_type') or '未归类'}</td>
                    <td>{r.get('risk_category', '')}</td>
                    <td>{r.get('risk_description', '')}</td>
                    <td>{r.get('related_activities', '')}</td>
                    <td>{r.get('current_measures', '')}</td>
                </tr>
                """
            section += "</table>"
        else:
            section += (
                '<p style="color: #ADADAD;">暂无涉及重要数据提供/委托处理/共同处理/出境的风险记录。'
                '若实际涉及，请在风险识别中补充并完善防护措施。</p>'
            )
        return section

    def _build_risk_appendix_html(self, risks):
        """构建报告附录：附录A 数据安全风险源清单 + 附录B 数据安全风险清单

        字段与标准表 1 / 表 5 对齐；危害程度/可能性显示标准级别名称。
        """
        from risk_engine import get_hazard_level_name, get_likelihood_level_name

        appendix = """
        <div style="page-break-before: always;">
        <h2>附录A 数据安全风险源清单</h2>
        <p style="font-size: 10pt; color: #4E4E4E;">依据 GB/T 45577-2025 9.2.1 风险归类分析形成。</p>
        <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
            <tr style="background-color: #F2F4F8;">
                <th>序号</th><th>风险类型</th><th>风险描述</th><th>风险源描述</th>
                <th>涉及的数据及类型、级别</th><th>涉及的数据处理活动</th>
            </tr>
        """
        if risks:
            for idx, risk in enumerate(risks, 1):
                appendix += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{risk.get('risk_type') or '未归类'}</td>
                    <td>{risk.get('risk_description', '')}</td>
                    <td>{risk.get('risk_source', '')}</td>
                    <td>{risk.get('affected_assets', '')}</td>
                    <td>{risk.get('related_activities', '')}</td>
                </tr>
                """
        else:
            appendix += '<tr><td colspan="6" style="text-align: center;">暂无风险记录</td></tr>'
        appendix += """
        </table>

        <h2>附录B 数据安全风险清单</h2>
        <p style="font-size: 10pt; color: #4E4E4E;">依据 GB/T 45577-2025 9.4 表 5 形成；风险等级按 9.3 表 4 定性矩阵评定（重大/高/中/低/轻微安全风险）。</p>
        <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
            <tr style="background-color: #F2F4F8;">
                <th>序号</th><th>风险类型</th><th>风险描述</th><th>风险危害程度</th>
                <th>风险发生的可能性</th><th>风险等级</th><th>涉及的数据及类型、级别</th><th>涉及的数据处理活动</th>
            </tr>
        """
        if risks:
            for idx, risk in enumerate(risks, 1):
                hazard_name = get_hazard_level_name(risk.get('hazard_level') or 1)
                likelihood_name = get_likelihood_level_name(
                    max(1, min(3, risk.get('likelihood') or 1))
                )
                appendix += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{risk.get('risk_type') or '未归类'}</td>
                    <td>{risk.get('risk_description', '')}</td>
                    <td style="text-align: center;">{hazard_name}</td>
                    <td style="text-align: center;">{likelihood_name}</td>
                    <td style="text-align: center;">{_level_display(risk.get('risk_level'))}</td>
                    <td>{risk.get('affected_assets', '')}</td>
                    <td>{risk.get('related_activities', '')}</td>
                </tr>
                """
        else:
            appendix += '<tr><td colspan="8" style="text-align: center;">暂无风险记录</td></tr>'
        appendix += """
        </table>
        <p style="font-size: 10pt; color: #4E4E4E; margin-top: 10px;">
            评估底稿（风险识别工作记录）与关键证据材料随报告另附。
        </p>
        </div>
        """
        return appendix

    def _update_preview(self):
        """更新预览"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目！")
            return

        self.progress_bar.setValue(20)

        # 加载数据
        if not self._load_report_data():
            QMessageBox.warning(self, "提示", "加载报告数据失败")
            return

        self.progress_bar.setValue(60)

        # 生成报告内容
        report_content = self._generate_report_content()
        self.preview_text.setHtml(report_content)

        self.progress_bar.setValue(100)
        QMessageBox.information(self, "成功", "报告预览已更新")

    def _generate_report(self):
        """生成报告"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目！")
            return

        self.progress_bar.setValue(0)

        # 加载数据
        if not self._load_report_data():
            QMessageBox.warning(self, "提示", "加载报告数据失败")
            return

        self.progress_bar.setValue(50)

        # 生成报告内容
        self._generate_report_content()

        self.progress_bar.setValue(100)
        QMessageBox.information(self, "成功", "报告生成成功！可以导出为Word或PDF格式")

    def _export_report(self):
        """导出报告"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目！")
            return

        # 加载数据（确保与预览和生成报告使用相同的数据源）
        if not self._load_report_data():
            QMessageBox.warning(self, "提示", "加载报告数据失败")
            return

        file_format = self.format_combo.currentText()

        # 获取报告名称并清理非法字符
        report_name = self.report_name_label.text()
        # 移除 Windows 文件名中的非法字符
        invalid_chars = ['<', '>', ':', '"', '/', '\\', '|', '?', '*']
        for char in invalid_chars:
            report_name = report_name.replace(char, '_')
        # 移除前后空格
        report_name = report_name.strip()

        if "Word" in file_format:
            file_filter = "Word 文档 (*.docx);;所有文件 (*.*)"
            default_name = f"{report_name}.docx"
        elif "Excel" in file_format:
            file_filter = "Excel 表格 (*.xlsx);;所有文件 (*.*)"
            default_name = f"{report_name}.xlsx"
        else:
            file_filter = "PDF 文档 (*.pdf);;所有文件 (*.*)"
            default_name = f"{report_name}.pdf"

        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "导出报告",
            default_name,
            file_filter
        )

        if file_path:
            # 确保文件路径以正确的扩展名结尾
            if "Word" in file_format and not file_path.lower().endswith('.docx'):
                file_path += '.docx'
            elif "PDF" in file_format and not file_path.lower().endswith('.pdf'):
                file_path += '.pdf'
            
            # 检查文件是否被其他程序打开
            if os.path.exists(file_path):
                try:
                    # 尝试删除文件以检查是否被占用
                    test_file = open(file_path, 'a')
                    test_file.close()
                except PermissionError:
                    QMessageBox.critical(
                        self,
                        "导出失败",
                        f"文件已被其他程序打开！\n\n请关闭以下程序中的文件：\n- Microsoft Word（如果是 Word 文档）\n- PDF 阅读器（如果是 PDF 文件）\n- 或其他正在使用该文件的程序\n\n文件路径：{file_path}"
                    )
                    return
            
            # 检查保存路径是否存在
            save_dir = os.path.dirname(file_path)
            if save_dir and not os.path.exists(save_dir):
                QMessageBox.critical(
                    self,
                    "导出失败",
                    f"保存路径不存在！\n\n路径：{save_dir}\n\n请选择其他保存位置。"
                )
                return
            
            # 检查是否有写入权限
            if save_dir and not os.access(save_dir, os.W_OK):
                QMessageBox.critical(
                    self,
                    "导出失败",
                    f"没有写入权限！\n\n路径：{save_dir}\n\n请选择其他保存位置（如桌面、文档等）。"
                )
                return
            
            # 整改 O2：导出移入后台线程（真实进度），主线程仅快照与收尾
            self._important_report_snapshot = self.important_report_check.isChecked()
            self._report_template_snapshot = self._load_report_template()
            self._report_data_frozen = True
            self.progress_bar.setValue(10)
            self.export_btn.setEnabled(False)
            self.generate_btn.setEnabled(False)
            self.preview_btn.setEnabled(False)
            self.export_combo_enabled = self.format_combo.isEnabled()
            self.format_combo.setEnabled(False)

            if "Word" in file_format:
                kind = "word"
            elif "Excel" in file_format:
                kind = "xlsx"
            else:
                kind = "pdf"
            self._export_worker = ExportWorker(self, kind, file_path)
            self._export_worker.progress.connect(self.progress_bar.setValue)
            self._export_worker.export_ok.connect(self._on_export_finished)
            self._export_worker.export_failed.connect(self._on_export_failed)
            self._export_worker.start()

    def _restore_export_controls(self):
        """O2：导出结束后恢复控件状态与数据解冻"""
        self._report_data_frozen = False
        self.export_btn.setEnabled(True)
        self.generate_btn.setEnabled(True)
        self.preview_btn.setEnabled(True)
        self.format_combo.setEnabled(True)

    def _on_export_finished(self, file_path):
        """O2：导出完成（主线程）：记录历史 + 打开入口 + 恢复控件"""
        self._restore_export_controls()
        self.progress_bar.setValue(100)

        # 整改 A5：写入报告历史
        self._record_report_history(file_path)

        # 整改 B3：导出成功后提供“打开文件 / 打开所在文件夹”入口
        box = QMessageBox(self)
        box.setWindowTitle("导出成功")
        box.setText(f"报告已成功导出到：\n{file_path}")
        open_file_btn = box.addButton("打开文件", QMessageBox.ButtonRole.ActionRole)
        open_dir_btn = box.addButton("打开所在文件夹", QMessageBox.ButtonRole.ActionRole)
        box.addButton("关闭", QMessageBox.ButtonRole.AcceptRole)
        box.exec()
        clicked = box.clickedButton()
        try:
            if clicked is open_file_btn:
                os.startfile(file_path)
            elif clicked is open_dir_btn:
                os.startfile(os.path.dirname(file_path) or os.getcwd())
        except OSError as e:
            QMessageBox.warning(self, "无法打开", f"打开失败：{e}")

        self._load_report_history()
        self._offer_encrypted_package(file_path)

    def _on_export_failed(self, msg: str):
        """O2：导出失败（主线程）：恢复控件 + 错误提示"""
        self._restore_export_controls()
        self.progress_bar.setValue(0)
        QMessageBox.critical(self, "导出失败", f"报告导出失败：\n{msg}")

    def _record_report_history(self, file_path):
        """整改 A5：导出成功后写入报告历史（此前 report_history 表从未被使用）"""
        if not self.current_project_id:
            return
        try:
            count = len(self.db.get_report_history(self.current_project_id))
            version = f"v{count + 1}"
            user_id = getattr(self.current_user, 'id', None) if self.current_user else None
            self.db.add_report_history(self.current_project_id, version, file_path, user_id)
        except Exception as e:
            logger.info(f"记录报告历史失败：{e}")

    def _load_report_history(self):
        """整改 A5：刷新报告历史表格"""
        if not hasattr(self, 'history_table'):
            return
        self.history_table.setRowCount(0)
        if not self.current_project_id:
            self.history_count_label.setText("共 0 份")
            return
        try:
            rows = self.db.get_report_history(self.current_project_id)
        except Exception:
            return
        for r in rows:
            row = self.history_table.rowCount()
            self.history_table.insertRow(row)
            for col, val in enumerate((
                    r.get("generated_at") or "",
                    r.get("report_version") or "",
                    r.get("report_path") or "",
                    r.get("generated_by_name") or "—")):
                self.history_table.setItem(row, col, QTableWidgetItem(val))
        self.history_count_label.setText(f"共 {len(rows)} 份")

    def _open_history_file(self, row, _col=0):
        """双击报告历史记录打开对应文件（整改 B3）"""
        item = self.history_table.item(row, 2)
        if not item:
            return
        path = item.text()
        if not path or not os.path.exists(path):
            QMessageBox.warning(self, "无法打开", f"报告文件不存在或已被移动：\n{path}")
            return
        try:
            os.startfile(path)
        except OSError as e:
            QMessageBox.warning(self, "无法打开", f"打开失败：{e}")

    def _load_report_template(self):
        """N10：读取报告模板定制项（system_config）"""
        keys = ("report_org_name", "report_header_text", "report_footer_text",
                "report_confidential_text", "report_contact", "report_logo_path")
        template = {}
        try:
            conn = self.db._get_connection()
            try:
                rows = conn.execute(
                    "SELECT config_key, config_value FROM system_config "
                    "WHERE config_key IN (?,?,?,?,?,?)", keys).fetchall()
            finally:
                self.db._close_conn(conn)
            for row in rows:
                name = row["config_key"] if hasattr(row, "keys") else row[0]
                val = (row["config_value"] if hasattr(row, "keys") else row[1]) or ""
                template[name.replace("report_", "", 1)] = val
        except Exception as e:
            logger.info(f"读取报告模板配置失败：{e}")
        return {k: v for k, v in template.items() if v}

    def _build_delivery_manifest(self, report_path):
        """N4：交付包清单（报告 + 证据/风险摘要，供加密 ZIP 使用）"""
        import json as _json
        manifest = {
            "product": "DSRA 数据安全风险评估工具",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "project_id": self.current_project_id,
            "report_file": os.path.basename(report_path),
        }
        try:
            conn = self.db._get_connection()
            try:
                row = conn.execute(
                    "SELECT name FROM projects WHERE id = ?",
                    (self.current_project_id,)).fetchone()
            finally:
                self.db._close_conn(conn)
            manifest["project_name"] = (row["name"] if row else "") or ""
            findings = self.db.get_evidence_findings(
                self.current_project_id, status="confirmed")
            manifest["confirmed_findings"] = len(findings)
            manifest["findings"] = [
                {"id": f["id"], "severity": f.get("severity"),
                 "title": f.get("title"), "item_code": f.get("item_code")}
                for f in findings[:200]]
        except Exception as e:
            manifest["error"] = str(e)[:200]
        return manifest

    def _offer_encrypted_package(self, report_path):
        """N4：导出成功后提供口令保护交付包（报告 + 清单）"""
        reply = QMessageBox.question(
            self, "生成加密交付包",
            "是否同时生成口令保护的交付包（ZIP，供客户当面交付）？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        pwd, ok = QInputDialog.getText(
            self, "设置交付包口令", "请输入交付包口令（至少 8 位）：",
            QLineEdit.EchoMode.Password)
        if not ok:
            return
        pwd = (pwd or "").strip()
        if len(pwd) < 8:
            QMessageBox.warning(self, "口令过弱", "口令长度至少 8 位")
            return
        try:
            import json as _json
            from utils_zipcrypto import create_encrypted_zip
            import tempfile
            manifest_path = os.path.join(
                tempfile.gettempdir(),
                f"dsra_manifest_{datetime.now().strftime('%Y%m%d%H%M%S')}.json")
            with open(manifest_path, "w", encoding="utf-8") as fh:
                _json.dump(self._build_delivery_manifest(report_path), fh,
                           ensure_ascii=False, indent=2)
            zip_path = os.path.splitext(report_path)[0] + "_交付包.zip"
            create_encrypted_zip(
                [(report_path, os.path.basename(report_path)),
                 (manifest_path, "交付清单.json")],
                zip_path, pwd, arc_prefix="")
            try:
                os.remove(manifest_path)
            except OSError:
                pass
            QMessageBox.information(
                self, "交付包已生成",
                f"加密交付包已生成：\n{zip_path}\n\n"
                "请通过安全渠道将口令单独告知接收方。")
        except Exception as e:
            QMessageBox.critical(self, "生成交付包失败", str(e))

    def _export_to_word(self, file_path):
        """导出 Word 文档（O6-b：实现迁至 ui/report/exporter_docx.py，此处仅转发）"""
        from .report.exporter_docx import export_report_docx
        export_report_docx(
            report_data=self.report_data,
            file_path=file_path,
            current_project_id=self.current_project_id,
            important_report=getattr(self, "_important_report_snapshot", False),
            flow_diagram_bytes=self._get_flow_diagram_bytes(),
            db=self.db,
            template=getattr(self, "_report_template_snapshot", None),
        )

    def _export_to_xlsx(self, file_path):
        """导出 Excel 报告（G：多工作表 + 模板信息）。"""
        from .report.exporter_xlsx import export_report_xlsx
        export_report_xlsx(
            self.report_data, file_path, db=self.db,
            current_project_id=self.current_project_id,
            template=getattr(self, "_report_template_snapshot", None))

    def _export_to_pdf(self, file_path):
        """导出 PDF 文档（O6-b：实现迁至 ui/report/exporter_pdf.py，此处仅转发）"""
        from .report.exporter_pdf import export_report_pdf
        export_report_pdf(
            report_data=self.report_data,
            file_path=file_path,
            current_project_id=self.current_project_id,
            important_report=getattr(self, "_important_report_snapshot", False),
            flow_diagram_bytes=self._get_flow_diagram_bytes(),
            db=self.db,
            template=getattr(self, "_report_template_snapshot", None),
        )

class ExportWorker(QThread):
    """整改 O2：后台导出线程（真实进度；O6-b 修复时补回被误删的类定义）。

    线程安全前提（已审计导出体）：
    - 仅访问 widget 的纯数据属性（db / report_data / current_project_id）；
    - _load_report_data 在 _report_data_frozen=True 时直接复用快照；
    - important_report 状态在主线程冻结。
    不触碰任何 QWidget 方法/成员。
    """
    progress = pyqtSignal(int)
    export_ok = pyqtSignal(str)
    export_failed = pyqtSignal(str)

    def __init__(self, widget, kind: str, file_path: str):
        super().__init__()
        self.widget = widget
        self.kind = kind          # word / pdf
        self.file_path = file_path
        self._cancelled = False

    def request_cancel(self):
        self._cancelled = True

    def run(self):
        try:
            self.progress.emit(30)
            if self.kind == "word":
                self.widget._export_to_word(self.file_path)
            elif self.kind == "xlsx":
                self.widget._export_to_xlsx(self.file_path)
            else:
                self.widget._export_to_pdf(self.file_path)
            self.progress.emit(100)
            self.export_ok.emit(self.file_path)
        except Exception as e:
            self.export_failed.emit(str(e))


class ReportGenerationThread(QThread):
    """报告生成线程"""

    progress = pyqtSignal(int)
    finished = pyqtSignal(bool, str)

    def __init__(self, report_data):
        """初始化

        Args:
            report_data: 报告数据
        """
        super().__init__()
        self.report_data = report_data

    def run(self):
        """运行线程"""
        try:
            # 模拟生成过程
            for i in range(0, 101, 10):
                self.progress.emit(i)
                self.msleep(100)

            self.finished.emit(True, "报告生成成功")
        except Exception as e:
            self.finished.emit(False, str(e))
