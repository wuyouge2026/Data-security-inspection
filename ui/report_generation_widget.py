"""
单机版数据安全风险评估软件 - 报告生成模块（统一样式版）
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QMessageBox, QFileDialog,
    QComboBox, QTextEdit, QProgressBar, QScrollArea
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont
from datetime import datetime
from . import ui_styles as styles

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
        row1_layout.addWidget(QLabel("报告格式:"))
        self.format_combo = QComboBox()
        self.format_combo.addItems(["Word文档 (.docx)", "PDF文档 (.pdf)"])
        self.format_combo.setStyleSheet(styles.COMBO_STYLE)
        row1_layout.addWidget(self.format_combo)
        row1_layout.addStretch()
        config_layout.addLayout(row1_layout)

        row2_layout = QHBoxLayout()
        row2_layout.addWidget(QLabel("报告名称:"))
        self.report_name_label = QLabel(f"网络数据安全风险评估报告_{datetime.now().strftime('%Y%m%d')}")
        self.report_name_label.setStyleSheet(f"font-weight: bold; color: {styles.COLORS['primary']};")
        row2_layout.addWidget(self.report_name_label)
        row2_layout.addStretch()
        config_layout.addLayout(row2_layout)

        row3_layout = QHBoxLayout()
        row3_layout.addWidget(QLabel("报告模板:"))
        row3_layout.addWidget(QLabel("标准模板 (符合GB/T45577-2025标准)"))
        row3_layout.addStretch()
        config_layout.addLayout(row3_layout)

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
        self.preview_text.setHtml("""
        <h2>网络数据安全风险评估报告</h2>
        <hr>
        <p style="color: #666;">请选择项目后点击"更新预览"查看报告内容</p>
        """)
        preview_layout.addWidget(self.preview_text)

        layout.addWidget(preview_group)

        # 进度条
        progress_widget = QWidget()
        progress_widget.setStyleSheet(f"background-color: {styles.COLORS['white']}; border-radius: 8px; padding: 15px;")
        progress_layout = QHBoxLayout(progress_widget)
        progress_layout.addWidget(QLabel("生成进度:"))
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        progress_layout.addWidget(self.progress_bar)
        layout.addWidget(progress_widget)

        # 按钮
        button_layout = QHBoxLayout()
        button_layout.addStretch()

        preview_btn = QPushButton("更新预览")
        preview_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        preview_btn.clicked.connect(self._update_preview)
        button_layout.addWidget(preview_btn)

        generate_btn = QPushButton("生成报告")
        generate_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        generate_btn.clicked.connect(self._generate_report)
        button_layout.addWidget(generate_btn)

        export_btn = QPushButton("导出报告")
        export_btn.setStyleSheet(styles.BUTTON_SUCCESS_STYLE)
        export_btn.clicked.connect(self._export_report)
        button_layout.addWidget(export_btn)

        button_layout.addStretch()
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
        note.setStyleSheet("background-color: #e3f2fd; padding: 10px; border-radius: 5px;")
        layout.addWidget(note)

        layout.addStretch()
        self.setLayout(layout)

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
            print(f"更新报告名称失败: {e}")

    def _on_project_changed(self, index):
        """项目改变"""
        project_id = self.project_combo.currentData()
        self.current_project_id = project_id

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
        """加载报告数据"""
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
            print(f"加载报告数据失败: {e}")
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
                print(f"警告：非法表名 '{table}'，跳过查询")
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

            # 统计风险数量
            risk_stats = {'high': 0, 'medium': 0, 'low': 0, 'total': len(risks)}
            for risk in risks:
                level = risk.get('risk_level')
                if level == 'high':
                    risk_stats['high'] += 1
                elif level == 'medium':
                    risk_stats['medium'] += 1
                elif level == 'low':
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
            print(f"加载风险数据失败: {e}")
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

        # 风险等级映射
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
        th, td {{ font-size: 10pt; padding: 6px 8px; border: 1px solid #333; }}
        th {{ background-color: #f0f0f0; font-weight: bold; }}
        .cover-page {{ text-align: center; padding-top: 120px; page-break-after: always; }}
        .cover-title {{ font-family: 'Microsoft YaHei', '微软雅黑', sans-serif; font-size: 14pt; font-weight: bold; margin-bottom: 60px; color: #1a3c6e; }}
        .cover-subtitle {{ font-size: 16px; color: #555; margin-bottom: 20px; }}
        .cover-info {{ font-size: 14px; color: #333; margin-top: 80px; line-height: 2.2; }}
        .cover-info td {{ padding: 5px 15px; text-align: left; }}
        .toc-page {{ page-break-after: always; }}
        .toc-title {{ font-family: 'Microsoft YaHei', '微软雅黑', sans-serif; font-size: 14pt; font-weight: bold; text-align: center; margin-bottom: 40px; }}
        .toc-item {{ display: flex; justify-content: space-between; padding: 6px 0; font-size: 10.5pt; border-bottom: 1px dotted #ccc; }}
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
            <div style="margin-top: 100px; font-size: 13px; color: #888;">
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
            <tr><td style="width: 20%; background-color: #f0f0f0;">评估项目名称</td><td style="width: 30%;">{proj_name}</td>
                <td style="width: 20%; background-color: #f0f0f0;">评估单位</td><td style="width: 30%;">{proj_org}</td></tr>
            <tr><td style="background-color: #f0f0f0;">统一社会信用代码</td><td>{proj_code}</td>
                <td style="background-color: #f0f0f0;">单位类型</td><td>{proj_type}</td></tr>
            <tr><td style="background-color: #f0f0f0;">所属行业</td><td>{proj_industry}</td>
                <td style="background-color: #f0f0f0;">数据安全负责人</td><td>{proj_officer}</td></tr>
            <tr><td style="background-color: #f0f0f0;">评估开始日期</td><td>{proj_start}</td>
                <td style="background-color: #f0f0f0;">评估结束日期</td><td>{proj_end}</td></tr>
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

        <div style="page-break-before: always;">
        <h2>3 网络数据和网络数据处理活动识别</h2>
        <h3>3.1 业务系统情况</h3>
        """
        business_systems = self.report_data.get('business_systems', [])
        if business_systems:
            html_content += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #f0f0f0;">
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
                <tr style="background-color: #f0f0f0;">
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
                <tr style="background-color: #f0f0f0;">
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
                <tr style="background-color: #f0f0f0;">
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
                <tr style="background-color: #f0f0f0;">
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
                <tr style="background-color: #f0f0f0;">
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
                <tr style="background-color: #f0f0f0;">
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
                    <tr style="background-color: #f0f0f0;">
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

        # 5 安全事件情况
        html_content += """
        <div style="page-break-before: always;">
        <h2>5 安全事件情况</h2>
        """
        security_incidents = self.report_data.get('security_incidents', [])
        if security_incidents:
            html_content += """
            <table border="1" cellpadding="5" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                <tr style="background-color: #f0f0f0;">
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
                <tr style="background-color: #f0f0f0;">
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
                <tr style="background-color: #f0f0f0;">
                    <th>序号</th><th>风险维度</th><th>风险类别</th><th>风险描述</th>
                    <th>风险等级</th><th>危害程度</th><th>可能性</th><th>风险分值</th><th>处置状态</th>
                </tr>
            """
            for idx, risk in enumerate(risks, 1):
                level_display = level_map.get(risk.get('risk_level'), '未评估')
                status_display = status_map.get(risk.get('completion_status'), '未处置')
                html_content += f"""
                <tr>
                    <td style="text-align: center;">{idx}</td>
                    <td>{risk.get('risk_dimension', '')}</td>
                    <td>{risk.get('risk_category', '')}</td>
                    <td>{risk.get('risk_description', '')[:50]}...</td>
                    <td style="text-align: center;">{level_display}</td>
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
                    <hr style="border: none; border-top: 1px dashed #ccc;">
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
            <tr style="background-color: #f0f0f0;">
                <th style="width: 25%;">角色</th>
                <th style="width: 25%;">姓名</th>
                <th style="width: 25%;">签字</th>
                <th style="width: 25%;">日期</th>
            </tr>
            <tr><td>评估组长</td><td></td><td></td><td></td></tr>
            <tr><td>数据安全负责人</td><td></td><td></td><td></td></tr>
            <tr><td>单位负责人</td><td></td><td></td><td></td></tr>
        </table>
        """

        return html_content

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
            
            try:
                self.progress_bar.setValue(30)

                if "Word" in file_format:
                    self._export_to_word(file_path)
                else:
                    self._export_to_pdf(file_path)

                self.progress_bar.setValue(100)
                QMessageBox.information(
                    self,
                    "导出成功",
                    f"报告已成功导出到：\n{file_path}"
                )

            except PermissionError as e:
                QMessageBox.critical(
                    self,
                    "导出失败",
                    f"权限错误：无法写入文件\n\n可能原因：\n"
                    f"1. 文件已被其他程序打开\n"
                    f"2. 没有写入权限\n"
                    f"3. 文件路径无效\n\n"
                    f"错误信息：{str(e)}\n\n"
                    f"建议：\n"
                    f"- 关闭所有可能使用该文件的程序\n"
                    f"- 尝试保存到其他位置（如桌面）\n"
                    f"- 以管理员身份运行软件"
                )
            except Exception as e:
                QMessageBox.critical(
                    self,
                    "导出失败",
                    f"报告导出失败：\n{str(e)}"
                )

    def _export_to_word(self, file_path):
        """导出为 Word 文档

        Args:
            file_path: 文件路径
        """
        # 重新加载数据以确保导出最新数据
        if not self._load_report_data():
            QMessageBox.warning(self, "提示", "加载报告数据失败")
            return

        try:
            from docx import Document
            from docx.shared import Pt, Inches, RGBColor
            from docx.enum.text import WD_ALIGN_PARAGRAPH
            from docx.oxml.ns import qn
            from docx.oxml import OxmlElement
        except ImportError:
            raise ImportError("请先安装 python-docx 库：pip install python-docx")

        doc = Document()

        # 设置默认字体和段落格式
        style = doc.styles['Normal']
        style.font.name = '微软雅黑'
        style.font.size = Pt(12)
        style._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')
        
        # 设置段落格式：首行缩进 2 字符，1.5 倍行距，段前段后 0
        paragraph_format = style.paragraph_format
        paragraph_format.first_line_indent = Pt(24)  # 首行缩进 2 字符（12pt * 2 = 24pt）
        paragraph_format.line_spacing = Pt(18)  # 1.5 倍行距（12pt * 1.5 = 18pt）
        paragraph_format.space_before = Pt(0)  # 段前 0
        paragraph_format.space_after = Pt(0)  # 段后 0
        
        # 设置标题样式也为宋体
        for s in doc.styles:
            if s.name.startswith('Heading'):
                s.font.name = '微软雅黑'
                s._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')
                # 标题不缩进，但设置行距和间距
                try:
                    if hasattr(s, 'paragraph_format'):
                        s.paragraph_format.line_spacing = Pt(18)
                        s.paragraph_format.space_before = Pt(0)
                        s.paragraph_format.space_after = Pt(0)
                except:
                    pass  # 如果样式没有 paragraph_format 属性，跳过
        
        def set_paragraph_format(paragraph, first_line_indent=True):
            """设置段落格式"""
            if paragraph:
                pPr = paragraph._element.get_or_add_pPr()
                
                # 设置首行缩进
                if first_line_indent:
                    ind = OxmlElement('w:ind')
                    ind.set(qn('w:firstLine'), '400')  # 约 2 字符
                    pPr.append(ind)
                
                # 设置 1.5 倍行距
                spacing = OxmlElement('w:spacing')
                spacing.set(qn('w:line'), '360')  # 1.5 倍行距（12pt * 1.5 * 20 = 360 twips）
                spacing.set(qn('w:lineRule'), 'auto')
                pPr.append(spacing)
                
                # 设置段前段后间距为 0
                spacing.set(qn('w:before'), '0')
                spacing.set(qn('w:after'), '0')
        
        def set_font(paragraph, font_name='微软雅黑', font_size=10.5):
            """设置段落字体（默认：微软雅黑，五号=10.5pt）"""
            if paragraph and paragraph.runs:
                for run in paragraph.runs:
                    run.font.name = font_name
                    run.font.size = Pt(font_size)
                    run._element.rPr.rFonts.set(qn('w:eastAsia'), font_name)
                # 设置段落格式
                set_paragraph_format(paragraph)
        
        def set_heading_font(heading, font_name='微软雅黑', font_size=14):
            """设置标题字体（默认：微软雅黑，14pt）"""
            if heading:
                try:
                    # 尝试设置 heading 的字体
                    if hasattr(heading, '_element') and hasattr(heading._element, 'rPr'):
                        heading._element.rPr.rFonts.set(qn('w:eastAsia'), font_name)
                    if heading.runs:
                        for run in heading.runs:
                            run.font.name = font_name
                            run.font.size = Pt(font_size)
                            run._element.rPr.rFonts.set(qn('w:eastAsia'), font_name)
                    # 标题不设置首行缩进
                    set_paragraph_format(heading, first_line_indent=False)
                except Exception as e:
                    # 如果设置失败，使用 set_font 方法
                    set_font(heading, font_name, font_size)

        def set_table_font(table, font_name='微软雅黑', font_size=10):
            """设置表格字体（默认：微软雅黑，10pt）"""
            for row in table.rows:
                for cell in row.cells:
                    for paragraph in cell.paragraphs:
                        for run in paragraph.runs:
                            run.font.name = font_name
                            run.font.size = Pt(font_size)
                            run._element.rPr.rFonts.set(qn('w:eastAsia'), font_name)

        # ====== 封面页 ======
        def add_blank_line(count=1):
            for _ in range(count):
                p = doc.add_paragraph()
                p.paragraph_format.space_before = Pt(0)
                p.paragraph_format.space_after = Pt(0)

        # 封面标题
        title = doc.add_paragraph()
        title.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = title.add_run('网络数据安全风险评估报告')
        run.font.name = '微软雅黑'
        run.font.size = Pt(14)
        run.bold = True
        run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

        add_blank_line(8)

        # 封面项目信息
        project = self.report_data['project']
        info_lines = [
            ('项目名称', project.get('name', '')),
            ('评估单位', project.get('organization', '')),
            ('所属行业', project.get('industry', '')),
            ('评估周期', f"{project.get('assessment_start_date', '—')} 至 {project.get('assessment_end_date', '—')}"),
            ('数据安全负责人', project.get('data_security_officer', '')),
            ('编制日期', datetime.now().strftime('%Y年%m月%d日')),
        ]
        for label, value in info_lines:
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(6)
            p.paragraph_format.space_after = Pt(6)
            run = p.add_run(f'{label}：')
            run.font.name = '微软雅黑'
            run.font.size = Pt(14)
            run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')
            run.bold = True
            run2 = p.add_run(value)
            run2.font.name = '微软雅黑'
            run2.font.size = Pt(14)
            run2._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

        add_blank_line(10)

        # 封面底部
        footer_p = doc.add_paragraph()
        footer_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        footer_run = footer_p.add_run('符合 GB/T 45577-2025《数据安全技术 数据安全风险评估方法》标准要求')
        footer_run.font.name = '微软雅黑'
        footer_run.font.size = Pt(10)
        footer_run.font.color.rgb = RGBColor(0x88, 0x88, 0x88)
        footer_run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

        # 封面分页
        doc.add_page_break()

        # ====== 目录页 ======
        toc_heading = doc.add_paragraph()
        toc_heading.alignment = WD_ALIGN_PARAGRAPH.CENTER
        toc_run = toc_heading.add_run('目 录')
        toc_run.font.name = '微软雅黑'
        toc_run.font.size = Pt(14)
        toc_run.bold = True
        toc_run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

        add_blank_line(2)

        toc_items = [
            '报告封面',
            '目 录',
            '声明',
            '基本信息表',
            '1 评估概述',
            '2 评估工作开展情况',
            '3 网络数据和网络数据处理活动识别',
            '4 网络数据安全风险识别',
            '5 安全事件情况',
            '6 关键业务和供应链网络安全情况',
            '7 风险分析与评价',
            '8 风险处置建议',
            '9 评估结论',
            '10 签字确认',
        ]
        toc_pages = ['I', 'II', 'III', 'IV', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10']
        for item, pg in zip(toc_items, toc_pages):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(4)
            run = p.add_run(item)
            run.font.name = '微软雅黑'
            run.font.size = Pt(12)
            run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')
            # 填满到页码
            p.add_run(' ' + ('.' * max(1, 60 - len(item))) + ' ' + pg).font.name = '微软雅黑'
            p.runs[-1].font.size = Pt(12)
            p.runs[-1]._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

        # 目录分页
        doc.add_page_break()

        # ====== 声明 ======
        heading = doc.add_heading('声  明', 1)
        set_heading_font(heading, '微软雅黑', 14)
        p = doc.add_paragraph(DISCLAIMER['content'])
        set_font(p, '微软雅黑', 10.5)
        p.paragraph_format.first_line_indent = Pt(21)  # 约2字符
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        run = p.add_run(DISCLAIMER['organization'])
        run.font.name = '微软雅黑'
        run.font.size = Pt(10.5)
        run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

        doc.add_page_break()

        # ====== 基本信息表 ======
        heading = doc.add_heading('基本信息表', 1)
        set_heading_font(heading, '微软雅黑', 14)
        table = doc.add_table(rows=4, cols=4)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)

        cells = table.rows[0].cells
        cells[0].text = '评估项目名称'
        cells[1].text = project.get('name', '')
        cells[2].text = '评估单位'
        cells[3].text = project.get('organization', '')

        cells = table.rows[1].cells
        cells[0].text = '统一社会信用代码'
        cells[1].text = project.get('organization_code', '')
        cells[2].text = '单位类型'
        cells[3].text = project.get('organization_type', '')

        cells = table.rows[2].cells
        cells[0].text = '所属行业'
        cells[1].text = project.get('industry', '')
        cells[2].text = '数据安全负责人'
        cells[3].text = project.get('data_security_officer', '')

        cells = table.rows[3].cells
        cells[0].text = '评估开始日期'
        cells[1].text = project.get('assessment_start_date', '')
        cells[2].text = '评估结束日期'
        cells[3].text = project.get('assessment_end_date', '')
        set_heading_font(heading, '微软雅黑', 16)
        table = doc.add_table(rows=4, cols=4)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)

        project = self.report_data['project']
        cells = table.rows[0].cells
        cells[0].text = '评估项目名称'
        cells[1].text = project.get('name', '')
        cells[2].text = '评估单位'
        cells[3].text = project.get('organization', '')

        cells = table.rows[1].cells
        cells[0].text = '统一社会信用代码'
        cells[1].text = project.get('organization_code', '')
        cells[2].text = '单位类型'
        cells[3].text = project.get('organization_type', '')

        cells = table.rows[2].cells
        cells[0].text = '所属行业'
        cells[1].text = project.get('industry', '')
        cells[2].text = '数据安全负责人'
        cells[3].text = project.get('data_security_officer', '')

        cells = table.rows[3].cells
        cells[0].text = '评估开始日期'
        cells[1].text = project.get('assessment_start_date', '')
        cells[2].text = '评估结束日期'
        cells[3].text = project.get('assessment_end_date', '')

        # 二、评估工作开展情况
        doc.add_page_break()
        doc.add_heading('二、评估工作开展情况', 1)
        if self.report_data.get('team_members'):
            table = doc.add_table(rows=1, cols=5)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '姓名'
            hdr_cells[1].text = '部门'
            hdr_cells[2].text = '职务'
            hdr_cells[3].text = '角色'
            hdr_cells[4].text = '任务分工'

            for member in self.report_data['team_members']:
                row_cells = table.add_row().cells
                row_cells[0].text = member.get('name', '')
                row_cells[1].text = member.get('department', '')
                row_cells[2].text = member.get('position', '')
                row_cells[3].text = member.get('role', '')
                row_cells[4].text = member.get('task_allocation', '')

        # 三、评估概述
        doc.add_page_break()
        doc.add_heading('三、评估概述', 1)

        doc.add_heading('3.1 评估目的', 2)
        p = doc.add_paragraph('本次数据安全风险评估旨在全面识别和评估被评估单位的网络数据安全风险状况，发现数据安全管理、数据处理活动、'
                         '数据安全技术以及个人信息保护等方面存在的风险隐患，提出针对性的风险处置建议，帮助被评估单位建立完善的数据安全管理体系，'
                         '提升数据安全防护能力，确保数据安全合规。')
        set_font(p)

        doc.add_heading('3.2 评估依据', 2)
        p = doc.add_paragraph('本次评估依据以下法律法规和标准规范进行：')
        set_font(p)
        laws = [
            '《中华人民共和国网络安全法》',
            '《中华人民共和国数据安全法》',
            '《中华人民共和国个人信息保护法》',
            '《数据安全风险评估管理办法》',
            '《GB/T45577-2025 数据安全技术 数据安全风险评估方法》',
            '《网络安全标准实践指南 — 网络数据安全风险评估实施指引》',
            '《GB/T 35273-2020 信息安全技术 个人信息安全规范》',
            '《GB/T 22239-2019 信息安全技术 网络安全等级保护基本要求》'
        ]
        for law in laws:
            p = doc.add_paragraph(law, style='List Bullet')
            set_font(p)

        doc.add_heading('3.3 评估对象和范围', 2)
        p = doc.add_paragraph('本次评估对象为被评估单位的网络数据安全状况，评估范围包括：')
        set_font(p)
        scopes = [
            '数据安全管理制度和组织架构',
            '数据处理活动（收集、存储、使用、传输、提供、公开、删除等）',
            '数据安全技术措施',
            '个人信息保护措施',
            '数据安全事件处置能力'
        ]
        for scope in scopes:
            p = doc.add_paragraph(scope, style='List Bullet')
            set_font(p)

        doc.add_heading('3.4 评估结论概要', 2)
        stats = self.report_data.get('risk_stats', {})
        p = doc.add_paragraph(f"本次评估共识别风险 {stats.get('total', 0)} 项，其中高风险 {stats.get('high', 0)} 项、"
                         f"中风险 {stats.get('medium', 0)} 项、低风险 {stats.get('low', 0)} 项。"
                         "主要风险集中在数据安全管理、数据处理活动、数据安全技术和个人信息保护四个维度。")
        set_font(p)

        # 四、业务系统情况
        doc.add_page_break()
        doc.add_heading('四、业务系统情况', 1)
        if self.report_data.get('business_systems'):
            table = doc.add_table(rows=1, cols=7)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '序号'
            hdr_cells[1].text = '系统名称'
            hdr_cells[2].text = '系统类型'
            hdr_cells[3].text = '业务功能'
            hdr_cells[4].text = '数据类型'
            hdr_cells[5].text = '用户规模'
            hdr_cells[6].text = '部署方式'

            for idx, system in enumerate(self.report_data['business_systems'], 1):
                row_cells = table.add_row().cells
                row_cells[0].text = str(idx)
                row_cells[1].text = system.get('name', '')
                row_cells[2].text = system.get('system_type', '')
                row_cells[3].text = system.get('business_function', '')
                row_cells[4].text = system.get('data_types', '')
                row_cells[5].text = system.get('user_scale', '')
                row_cells[6].text = system.get('deployment_mode', '')
        else:
            p = doc.add_paragraph('暂无业务系统信息')
            set_font(p)

        # 五、数据分类分级情况
        doc.add_page_break()
        doc.add_heading('五、数据分类分级情况', 1)
        if self.report_data.get('data_classification'):
            table = doc.add_table(rows=1, cols=8)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '序号'
            hdr_cells[1].text = '数据名称'
            hdr_cells[2].text = '数据类型'
            hdr_cells[3].text = '数据级别'
            hdr_cells[4].text = '数据量'
            hdr_cells[5].text = '涉及业务'
            hdr_cells[6].text = '涉及系统'
            hdr_cells[7].text = '处理活动'

            for idx, data in enumerate(self.report_data['data_classification'], 1):
                row_cells = table.add_row().cells
                row_cells[0].text = str(idx)
                row_cells[1].text = data.get('data_name', '')
                row_cells[2].text = data.get('data_type', '')
                row_cells[3].text = data.get('data_level', '')
                row_cells[4].text = data.get('data_volume', '')
                row_cells[5].text = data.get('involved_business', '')
                row_cells[6].text = data.get('involved_system', '')
                row_cells[7].text = data.get('processing_activities', '')
        else:
            p = doc.add_paragraph('暂无数据分类分级信息')
            set_font(p)

        # 5.1 数据资产调研情况
        doc.add_page_break()
        doc.add_heading('5.1 数据资产调研情况', 1)
        if self.report_data.get('data_asset_structured'):
            table = doc.add_table(rows=1, cols=8)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '序号'
            hdr_cells[1].text = '数据资产名称'
            hdr_cells[2].text = '数据资产类型'
            hdr_cells[3].text = '数据量级'
            hdr_cells[4].text = '存储位置'
            hdr_cells[5].text = '访问控制'
            hdr_cells[6].text = '备份策略'
            hdr_cells[7].text = '责任人'

            for idx, data in enumerate(self.report_data['data_asset_structured'], 1):
                row_cells = table.add_row().cells
                row_cells[0].text = str(idx)
                row_cells[1].text = data.get('asset_name', '')
                row_cells[2].text = data.get('asset_type', '')
                row_cells[3].text = data.get('data_scale', '')
                row_cells[4].text = data.get('storage_location', '')
                row_cells[5].text = data.get('access_control', '')
                row_cells[6].text = data.get('backup_strategy', '')
                row_cells[7].text = data.get('responsible_person', '')
        else:
            p = doc.add_paragraph('暂无结构化数据资产调研信息')
            set_font(p)

        # 六、数据处理活动情况
        doc.add_page_break()
        doc.add_heading('六、数据处理活动情况', 1)
        if self.report_data.get('data_activities'):
            table = doc.add_table(rows=1, cols=7)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '序号'
            hdr_cells[1].text = '活动类型'
            hdr_cells[2].text = '活动描述'
            hdr_cells[3].text = '涉及数据类型'
            hdr_cells[4].text = '处理目的'
            hdr_cells[5].text = '数据主体'
            hdr_cells[6].text = '安全措施'

            for idx, activity in enumerate(self.report_data['data_activities'], 1):
                row_cells = table.add_row().cells
                row_cells[0].text = str(idx)
                row_cells[1].text = activity.get('activity_type', '')
                row_cells[2].text = activity.get('activity_description', '')
                row_cells[3].text = activity.get('involved_data_types', '')
                row_cells[4].text = activity.get('processing_purpose', '')
                row_cells[5].text = activity.get('data_subject', '')
                row_cells[6].text = activity.get('security_measures', '')
        else:
            p = doc.add_paragraph('暂无数据处理活动信息')
            set_font(p)

        # 七、安全防护措施情况
        doc.add_page_break()
        doc.add_heading('七、安全防护措施情况', 1)
        if self.report_data.get('security_measures'):
            table = doc.add_table(rows=1, cols=7)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '序号'
            hdr_cells[1].text = '措施类别'
            hdr_cells[2].text = '措施名称'
            hdr_cells[3].text = '实施状态'
            hdr_cells[4].text = '实施范围'
            hdr_cells[5].text = '责任部门'
            hdr_cells[6].text = '有效性评估'

            for idx, measure in enumerate(self.report_data['security_measures'], 1):
                row_cells = table.add_row().cells
                row_cells[0].text = str(idx)
                row_cells[1].text = measure.get('measure_category', '')
                row_cells[2].text = measure.get('measure_name', '')
                row_cells[3].text = measure.get('implementation_status', '')
                row_cells[4].text = measure.get('implementation_scope', '')
                row_cells[5].text = measure.get('responsible_dept', '')
                row_cells[6].text = measure.get('effectiveness_evaluation', '')
        else:
            p = doc.add_paragraph('暂无安全防护措施信息')
            set_font(p)

        # 八、调研访谈情况
        doc.add_page_break()
        doc.add_heading('八、调研访谈情况', 1)
        if self.report_data.get('interview_results'):
            interview_stats = self.report_data.get('interview_stats', {})
            
            # 访谈评估统计
            doc.add_heading('8.1 访谈评估统计', 2)
            table = doc.add_table(rows=5, cols=2)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            
            stats_data = [
                ('符合', interview_stats.get('符合', 0)),
                ('部分符合', interview_stats.get('部分符合', 0)),
                ('不符合', interview_stats.get('不符合', 0)),
                ('不适用', interview_stats.get('不适用', 0))
            ]
            
            for idx, (result, count) in enumerate(stats_data):
                row_cells = table.rows[idx].cells
                row_cells[0].text = result
                row_cells[1].text = str(count)
            
            # 按大项分类统计
            doc.add_heading('8.2 按评估大项统计', 2)
            category_stats = {}
            for result in self.report_data['interview_results']:
                major_cat = result.get('major_category', '未分类')
                if major_cat not in category_stats:
                    category_stats[major_cat] = {'符合': 0, '部分符合': 0, '不符合': 0, '不适用': 0}
                res = result.get('result', '不适用')
                if res in category_stats[major_cat]:
                    category_stats[major_cat][res] += 1
            
            table = doc.add_table(rows=1, cols=5)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '评估大项'
            hdr_cells[1].text = '符合'
            hdr_cells[2].text = '部分符合'
            hdr_cells[3].text = '不符合'
            hdr_cells[4].text = '不适用'
            
            for cat, stats_dict in category_stats.items():
                row_cells = table.add_row().cells
                row_cells[0].text = cat
                row_cells[1].text = str(stats_dict.get('符合', 0))
                row_cells[2].text = str(stats_dict.get('部分符合', 0))
                row_cells[3].text = str(stats_dict.get('不符合', 0))
                row_cells[4].text = str(stats_dict.get('不适用', 0))
            
            # 不符合和部分符合的详细说明
            non_compliant_results = [r for r in self.report_data['interview_results'] if r.get('result') in ['不符合', '部分符合']]
            if non_compliant_results:
                doc.add_heading('8.3 不符合/部分符合项详情', 2)
                table = doc.add_table(rows=1, cols=7)
                table.style = 'Light Grid Accent 1'
                set_table_font(table, '微软雅黑', 10)
                hdr_cells = table.rows[0].cells
                hdr_cells[0].text = '序号'
                hdr_cells[1].text = '评估大项'
                hdr_cells[2].text = '评估子项'
                hdr_cells[3].text = '评估内容'
                hdr_cells[4].text = '评估结果'
                hdr_cells[5].text = '风险说明'
                hdr_cells[6].text = '备注'
                
                for idx, result in enumerate(non_compliant_results, 1):
                    row_cells = table.add_row().cells
                    row_cells[0].text = str(idx)
                    row_cells[1].text = result.get('major_category', '')
                    row_cells[2].text = result.get('sub_category', '')
                    row_cells[3].text = result.get('content', '')
                    row_cells[4].text = result.get('result', '')
                    row_cells[5].text = result.get('risk_description', '')
                    row_cells[6].text = result.get('notes', '')
        else:
            p = doc.add_paragraph('暂无调研访谈记录')
            set_font(p)

        # 九、网络数据安全风险识别
        doc.add_page_break()
        doc.add_heading('九、网络数据安全风险识别', 1)
        risks = self.report_data.get('risks', [])
        if risks:
            level_map_w = {'high': '高', 'medium': '中', 'low': '低', None: '未评估'}
            table = doc.add_table(rows=1, cols=6)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '序号'
            hdr_cells[1].text = '风险维度'
            hdr_cells[2].text = '风险类别'
            hdr_cells[3].text = '风险描述'
            hdr_cells[4].text = '风险等级'
            hdr_cells[5].text = '当前防护措施'

            for idx, risk in enumerate(risks, 1):
                row_cells = table.add_row().cells
                row_cells[0].text = str(idx)
                row_cells[1].text = risk.get('risk_dimension', '')
                row_cells[2].text = risk.get('risk_category', '')
                row_cells[3].text = risk.get('risk_description', '')
                row_cells[4].text = level_map_w.get(risk.get('risk_level'), '未评估')
                row_cells[5].text = risk.get('current_measures', '')
        else:
            p = doc.add_paragraph('暂无风险识别记录')
            set_font(p)

        # 十、安全事件情况
        doc.add_page_break()
        doc.add_heading('十、安全事件情况', 1)
        if self.report_data.get('security_incidents'):
            table = doc.add_table(rows=1, cols=7)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '序号'
            hdr_cells[1].text = '事件名称'
            hdr_cells[2].text = '事件类型'
            hdr_cells[3].text = '事件等级'
            hdr_cells[4].text = '发生时间'
            hdr_cells[5].text = '影响数据类型'
            hdr_cells[6].text = '事件结果'

            for idx, incident in enumerate(self.report_data['security_incidents'], 1):
                row_cells = table.add_row().cells
                row_cells[0].text = str(idx)
                row_cells[1].text = incident.get('incident_name', '')
                row_cells[2].text = incident.get('incident_type', '')
                row_cells[3].text = incident.get('incident_level', '')
                row_cells[4].text = incident.get('incident_date', '')
                row_cells[5].text = incident.get('affected_data_types', '')
                row_cells[6].text = incident.get('incident_result', '')
        else:
            p = doc.add_paragraph('暂无安全事件记录')
            set_font(p)

        # 十一、风险评估情况
        doc.add_page_break()
        doc.add_heading('十一、风险评估情况', 1)

        doc.add_heading('11.1 风险总体情况', 2)
        stats = self.report_data.get('risk_stats', {})
        p = doc.add_paragraph(f"本次评估共识别风险 {stats.get('total', 0)} 项，其中高风险 {stats.get('high', 0)} 项、"
                         f"中风险 {stats.get('medium', 0)} 项、低风险 {stats.get('low', 0)} 项。")
        set_font(p)

        # 按风险维度分析
        risk_by_dimension = self.report_data.get('risk_by_dimension', {})
        if risk_by_dimension:
            doc.add_heading('11.2 风险维度分布', 2)
            table = doc.add_table(rows=1, cols=5)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '风险维度'
            hdr_cells[1].text = '风险数量'
            hdr_cells[2].text = '高风险'
            hdr_cells[3].text = '中风险'
            hdr_cells[4].text = '低风险'

            for dim, dim_risks in risk_by_dimension.items():
                high_count = sum(1 for r in dim_risks if r.get('risk_level') == 'high')
                medium_count = sum(1 for r in dim_risks if r.get('risk_level') == 'medium')
                low_count = sum(1 for r in dim_risks if r.get('risk_level') == 'low')
                row_cells = table.add_row().cells
                row_cells[0].text = dim
                row_cells[1].text = str(len(dim_risks))
                row_cells[2].text = str(high_count)
                row_cells[3].text = str(medium_count)
                row_cells[4].text = str(low_count)

        doc.add_heading('11.3 风险详细列表', 2)
        if self.report_data.get('risks'):
            table = doc.add_table(rows=1, cols=9)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '序号'
            hdr_cells[1].text = '风险维度'
            hdr_cells[2].text = '风险类别'
            hdr_cells[3].text = '风险描述'
            hdr_cells[4].text = '风险等级'
            hdr_cells[5].text = '危害程度'
            hdr_cells[6].text = '可能性'
            hdr_cells[7].text = '风险分值'
            hdr_cells[8].text = '处置状态'

            level_map = {'high': '高', 'medium': '中', 'low': '低', None: '未评估'}
            status_map = {'pending': '待处理', 'in_progress': '处理中', 'completed': '已完成', None: '未处置'}

            for idx, risk in enumerate(self.report_data['risks'], 1):
                row_cells = table.add_row().cells
                row_cells[0].text = str(idx)
                row_cells[1].text = risk.get('risk_dimension', '')
                row_cells[2].text = risk.get('risk_category', '')
                row_cells[3].text = risk.get('risk_description', '')[:50] + '...'
                row_cells[4].text = level_map.get(risk.get('risk_level'), '未评估')
                row_cells[5].text = str(risk.get('hazard_level', 'N/A'))
                row_cells[6].text = str(risk.get('likelihood', 'N/A'))
                row_cells[7].text = str(risk.get('risk_score', 'N/A'))
                row_cells[8].text = status_map.get(risk.get('completion_status'), '未处置')

        # 十二、风险处置建议
        doc.add_page_break()
        doc.add_heading('十二、风险处置建议', 1)
        if self.report_data.get('risks'):
            for idx, risk in enumerate(self.report_data['risks'], 1):
                if risk.get('disposal_measures'):
                    doc.add_heading(f"12.{idx} {risk.get('risk_category', '')}", 2)
                    p = doc.add_paragraph(f"风险描述：{risk.get('risk_description', '')}")
                    set_font(p)
                    p = doc.add_paragraph(f"整改措施：{risk.get('disposal_measures', '')}")
                    set_font(p)
                    p = doc.add_paragraph(f"负责人：{risk.get('responsible_person', '未指定')}    "
                                    f"完成期限：{risk.get('deadline', '未设定')}    "
                                    f"优先级：{risk.get('priority', '中')}")
                    set_font(p)

        # 十三、评估结论
        doc.add_page_break()
        doc.add_heading('十三、评估结论', 1)

        doc.add_heading('13.1 总体评价', 2)
        p = doc.add_paragraph('综合评估结果，被评估单位在数据安全管理、数据处理活动、数据安全技术和个人信息保护等方面存在不同程度的风险。'
                         '评估单位应高度重视数据安全风险，加快整改落实，持续完善数据安全管理体系。')
        set_font(p)

        doc.add_heading('13.2 主要发现', 2)
        p = doc.add_paragraph('本次评估发现的主要问题包括：')
        set_font(p)
        findings = [
            '数据安全管理制度体系有待完善',
            '部分数据处理活动缺乏充分的安全保护措施',
            '数据安全技术防护措施需要加强',
            '个人信息保护机制需要进一步健全'
        ]
        for finding in findings:
            p = doc.add_paragraph(finding, style='List Bullet')
            set_font(p)

        doc.add_heading('13.3 改进建议', 2)
        p = doc.add_paragraph('针对评估发现的问题，提出以下改进建议：')
        set_font(p)
        suggestions = [
            '建立完善的数据安全管理制度体系，明确数据安全责任',
            '加强数据安全技术防护措施，提升安全防护能力',
            '定期开展数据安全培训，提高全员安全意识',
            '建立数据安全事件应急响应机制，提升应急处置能力',
            '持续跟踪风险处置进度，确保整改措施落实到位',
            '定期开展数据安全风险评估，持续改进数据安全管理水平'
        ]
        for suggestion in suggestions:
            p = doc.add_paragraph(suggestion, style='List Number')
            set_font(p)

        # 十四、附件 - 佐证材料
        doc.add_page_break()
        doc.add_heading('十四、附件 - 佐证材料', 1)
        
        # 获取所有访谈结果的佐证材料
        all_evidence = []
        if self.db and self.current_project_id:
            try:
                # 获取所有访谈结果
                interview_results = self.db.get_interview_results(self.current_project_id)
                for result in interview_results:
                    result_id = result.get('id')
                    if result_id:
                        materials = self.db.get_evidence_materials(result_id)
                        if materials:
                            # 获取评估项内容
                            item_content = result.get('content', '')
                            for material in materials:
                                all_evidence.append({
                                    'item_content': item_content,
                                    'file_name': material.get('file_name', ''),
                                    'file_path': material.get('file_path', ''),
                                    'file_size': material.get('file_size', 0),
                                    'file_type': material.get('file_type', ''),
                                    'upload_time': material.get('upload_time', ''),
                                })
            except Exception as e:
                print(f"获取佐证材料失败：{e}")
        
        if all_evidence:
            p = doc.add_paragraph(f'本次评估共上传佐证材料 {len(all_evidence)} 份，清单如下：')
            set_font(p)
            doc.add_paragraph()
            
            # 创建佐证材料列表
            table = doc.add_table(rows=1, cols=5)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '序号'
            hdr_cells[1].text = '评估内容'
            hdr_cells[2].text = '文件名'
            hdr_cells[3].text = '文件大小'
            hdr_cells[4].text = '上传时间'
            
            for idx, evidence in enumerate(all_evidence, 1):
                row_cells = table.add_row().cells
                row_cells[0].text = str(idx)
                row_cells[1].text = evidence['item_content'][:50] + ('...' if len(evidence['item_content']) > 50 else '')
                row_cells[2].text = evidence['file_name']
                
                # 格式化文件大小
                file_size = evidence['file_size']
                if file_size:
                    if file_size < 1024:
                        size_str = f"{file_size} B"
                    elif file_size < 1024 * 1024:
                        size_str = f"{file_size / 1024:.2f} KB"
                    else:
                        size_str = f"{file_size / (1024 * 1024):.2f} MB"
                else:
                    size_str = 'N/A'
                row_cells[3].text = size_str
                
                # 格式化上传时间
                upload_time = evidence['upload_time']
                if upload_time:
                    try:
                        # 尝试解析时间
                        if isinstance(upload_time, str):
                            time_str = upload_time.replace('T', ' ')[:19]
                        else:
                            time_str = str(upload_time)[:19]
                        row_cells[4].text = time_str
                    except:
                        row_cells[4].text = str(upload_time)
                else:
                    row_cells[4].text = 'N/A'
        else:
            p = doc.add_paragraph('暂无佐证材料。')
            set_font(p)
        
        doc.add_paragraph()

        # 十五、签字确认
        doc.add_page_break()
        doc.add_heading('十五、签字确认', 1)
        table = doc.add_table(rows=4, cols=4)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)

        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '角色'
        hdr_cells[1].text = '姓名'
        hdr_cells[2].text = '签字'
        hdr_cells[3].text = '日期'

        roles = ['评估组长', '数据安全负责人', '单位负责人']
        for i, role in enumerate(roles, 1):
            cells = table.rows[i].cells
            cells[0].text = role

        # 保存文档
        doc.save(file_path)

    def _export_to_pdf(self, file_path):
        """导出为PDF文档

        Args:
            file_path: 文件路径
        """
        # 重新加载数据以确保导出最新数据
        if not self._load_report_data():
            QMessageBox.warning(self, "提示", "加载报告数据失败")
            return

        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import cm
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib import colors
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont
        except ImportError:
            raise ImportError("请先安装reportlab库：pip install reportlab")

        # 注册中文字体（使用宋体）
        try:
            # 尝试从系统字体目录加载微软雅黑
            pdfmetrics.registerFont(TTFont('Microsoft YaHei', 'C:/Windows/Fonts/msyh.ttc'))
            chinese_font = 'Microsoft YaHei'
        except:
            try:
                pdfmetrics.registerFont(TTFont('Microsoft YaHei', 'msyh.ttc'))
                chinese_font = 'Microsoft YaHei'
            except:
                try:
                    # 尝试宋体作为备选
                    pdfmetrics.registerFont(TTFont('SimSun', 'C:/Windows/Fonts/simsun.ttc'))
                    chinese_font = 'SimSun'
                except:
                    try:
                        pdfmetrics.registerFont(TTFont('Chinese', 'C:/Windows/Fonts/simhei.ttf'))
                        chinese_font = 'Chinese'
                    except:
                        chinese_font = 'Helvetica'  # 如果找不到中文字体，使用默认字体

        doc = SimpleDocTemplate(file_path, pagesize=A4,
                                rightMargin=2*cm, leftMargin=2*cm,
                                topMargin=2*cm, bottomMargin=2*cm)

        # 创建样式（正文五号=10.5pt，表格内文字10pt）
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontName=chinese_font,
            fontSize=18,
            alignment=1,  # 居中
            spaceAfter=30
        )
        heading1_style = ParagraphStyle(
            'CustomHeading1',
            parent=styles['Heading1'],
            fontName=chinese_font,
            fontSize=14,
            spaceAfter=12
        )
        heading2_style = ParagraphStyle(
            'CustomHeading2',
            parent=styles['Heading2'],
            fontName=chinese_font,
            fontSize=12,
            spaceAfter=10
        )
        normal_style = ParagraphStyle(
            'CustomNormal',
            parent=styles['Normal'],
            fontName=chinese_font,
            fontSize=10.5,  # 五号字
            spaceAfter=6
        )

        story = []

        # ====== 封面页 ======
        cover_title_style = ParagraphStyle(
            'CoverTitle',
            parent=styles['Normal'],
            fontName=chinese_font,
            fontSize=14,
            alignment=1,
            spaceAfter=20,
            spaceBefore=200
        )
        cover_info_style = ParagraphStyle(
            'CoverInfo',
            parent=styles['Normal'],
            fontName=chinese_font,
            fontSize=10.5,
            alignment=1,
            spaceAfter=10
        )
        cover_label_style = ParagraphStyle(
            'CoverLabel',
            parent=styles['Normal'],
            fontName=chinese_font,
            fontSize=10.5,
            alignment=1,
            spaceAfter=10
        )
        cover_footer_style = ParagraphStyle(
            'CoverFooter',
            parent=styles['Normal'],
            fontName=chinese_font,
            fontSize=10,
            alignment=1,
            spaceAfter=6,
            textColor=colors.grey
        )

        project = self.report_data['project']

        story.append(Paragraph("网络数据安全风险评估报告", cover_title_style))
        story.append(Spacer(1, 1.5*cm))
        story.append(Paragraph(project.get('name', ''), cover_info_style))
        story.append(Spacer(1, 2*cm))

        info_rows = [
            ('评估单位', project.get('organization', '')),
            ('所属行业', project.get('industry', '')),
            ('评估周期', f"{project.get('assessment_start_date', '—')} 至 {project.get('assessment_end_date', '—')}"),
            ('数据安全负责人', project.get('data_security_officer', '')),
            ('编制日期', datetime.now().strftime('%Y年%m月%d日')),
        ]
        for label, value in info_rows:
            p = Paragraph(f'<b>{label}：</b>{value}', cover_label_style)
            story.append(p)

        story.append(Spacer(1, 3*cm))
        story.append(Paragraph('符合 GB/T 45577-2025《数据安全技术 数据安全风险评估方法》标准要求', cover_footer_style))
        story.append(Paragraph('机密 · 仅限授权使用', cover_footer_style))

        # 封面分页
        from reportlab.platypus import PageBreak
        story.append(PageBreak())

        # ====== 目录页 ======
        toc_title_style = ParagraphStyle(
            'TocTitle',
            parent=styles['Heading1'],
            fontName=chinese_font,
            fontSize=20,
            alignment=1,
            spaceAfter=30
        )
        toc_item_style = ParagraphStyle(
            'TocItem',
            parent=styles['Normal'],
            fontName=chinese_font,
            fontSize=11,
            spaceAfter=8,
            leading=18
        )

        story.append(Paragraph("目  录", toc_title_style))
        story.append(Spacer(1, 0.5*cm))

        toc_data = [
            ('报告封面', 'I'),
            ('目  录', 'II'),
            ('声  明', 'III'),
            ('基本信息表', 'IV'),
            ('1 评估概述', '1'),
            ('2 评估工作开展情况', '2'),
            ('3 网络数据和网络数据处理活动识别', '3'),
            ('4 网络数据安全风险识别', '4'),
            ('5 安全事件情况', '5'),
            ('6 关键业务和供应链网络安全情况', '6'),
            ('7 风险分析与评价', '7'),
            ('8 风险处置建议', '8'),
            ('9 评估结论', '9'),
            ('10 签字确认', '10'),
        ]
        for chapter, page in toc_data:
            dots = '.' * max(1, 58 - len(chapter) - len(page))
            story.append(Paragraph(f'{chapter} {dots} {page}', toc_item_style))

        story.append(PageBreak())

        # ====== 声明 ======
        story.append(Paragraph("声  明", heading1_style))
        story.append(Paragraph(DISCLAIMER['content'], normal_style))
        p = Paragraph(DISCLAIMER['organization'], normal_style)
        p.alignment = 2  # 右对齐
        story.append(p)
        story.append(Spacer(1, 0.5*cm))
        story.append(PageBreak())

        # ====== 基本信息表 ======
        story.append(Paragraph("基本信息表", heading1_style))
        data = [
            ['评估项目名称', project.get('name', ''), '评估单位', project.get('organization', '')],
            ['统一社会信用代码', project.get('organization_code', ''), '单位类型', project.get('organization_type', '')],
            ['所属行业', project.get('industry', ''), '数据安全负责人', project.get('data_security_officer', '')],
            ['评估开始日期', project.get('assessment_start_date', ''), '评估结束日期', project.get('assessment_end_date', '')]
        ]

        table = Table(data, colWidths=[4*cm, 4*cm, 4*cm, 4*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
            ('BACKGROUND', (2, 0), (2, -1), colors.lightgrey),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
        story.append(Spacer(1, 0.5*cm))

        # 二、评估团队
        story.append(PageBreak())
        story.append(Paragraph("二、评估团队", heading1_style))
        if self.report_data.get('team_members'):
            data = [['姓名', '部门', '职务', '角色', '任务分工']]
            for member in self.report_data['team_members']:
                data.append([
                    member.get('name', ''),
                    member.get('department', ''),
                    member.get('position', ''),
                    member.get('role', ''),
                    member.get('task_allocation', '')
                ])

            table = Table(data, colWidths=[3*cm, 3*cm, 3*cm, 2.5*cm, 4.5*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
        story.append(Spacer(1, 0.5*cm))

        # 三、评估概述
        story.append(PageBreak())
        story.append(Paragraph("三、评估概述", heading1_style))

        story.append(Paragraph("3.1 评估目的", heading2_style))
        story.append(Paragraph("本次数据安全风险评估旨在全面识别和评估被评估单位的网络数据安全风险状况，发现数据安全管理、数据处理活动、"
                              "数据安全技术以及个人信息保护等方面存在的风险隐患，提出针对性的风险处置建议，帮助被评估单位建立完善的数据安全管理体系，"
                              "提升数据安全防护能力，确保数据安全合规。", normal_style))

        story.append(Paragraph("3.2 评估依据", heading2_style))
        story.append(Paragraph("本次评估依据以下法律法规和标准规范进行：", normal_style))
        laws = [
            '《中华人民共和国网络安全法》',
            '《中华人民共和国数据安全法》',
            '《中华人民共和国个人信息保护法》',
            '《数据安全风险评估管理办法》',
            '《GB/T45577-2025 数据安全技术 数据安全风险评估方法》',
            '《网络安全标准实践指南 — 网络数据安全风险评估实施指引》',
            '《GB/T 35273-2020 信息安全技术 个人信息安全规范》',
            '《GB/T 22239-2019 信息安全技术 网络安全等级保护基本要求》'
        ]
        for law in laws:
            story.append(Paragraph(f"• {law}", normal_style))

        story.append(Paragraph("3.3 评估对象和范围", heading2_style))
        story.append(Paragraph("本次评估对象为被评估单位的网络数据安全状况，评估范围包括：", normal_style))
        scopes = [
            '数据安全管理制度和组织架构',
            '数据处理活动（收集、存储、使用、传输、提供、公开、删除等）',
            '数据安全技术措施',
            '个人信息保护措施',
            '数据安全事件处置能力'
        ]
        for scope in scopes:
            story.append(Paragraph(f"• {scope}", normal_style))

        story.append(Paragraph("3.4 评估结论概要", heading2_style))
        stats = self.report_data.get('risk_stats', {})
        story.append(Paragraph(f"本次评估共识别风险 {stats.get('total', 0)} 项，其中高风险 {stats.get('high', 0)} 项、"
                              f"中风险 {stats.get('medium', 0)} 项、低风险 {stats.get('low', 0)} 项。"
                              "主要风险集中在数据安全管理、数据处理活动、数据安全技术和个人信息保护四个维度。", normal_style))
        story.append(Spacer(1, 0.5*cm))

        # 四、业务系统情况
        story.append(PageBreak())
        story.append(Paragraph("四、业务系统情况", heading1_style))
        if self.report_data.get('business_systems'):
            data = [['序号', '系统名称', '系统类型', '业务功能', '数据类型', '用户规模', '部署方式']]
            for idx, system in enumerate(self.report_data['business_systems'], 1):
                data.append([
                    str(idx),
                    system.get('name', ''),
                    system.get('system_type', ''),
                    system.get('business_function', ''),
                    system.get('data_types', ''),
                    system.get('user_scale', ''),
                    system.get('deployment_mode', '')
                ])
            table = Table(data, colWidths=[1.2*cm, 2.5*cm, 2*cm, 2.5*cm, 2.5*cm, 2*cm, 2*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
        else:
            story.append(Paragraph("暂无业务系统信息", normal_style))
        story.append(Spacer(1, 0.5*cm))

        # 五、数据分类分级情况
        story.append(PageBreak())
        story.append(Paragraph("五、数据分类分级情况", heading1_style))
        if self.report_data.get('data_classification'):
            data = [['序号', '数据名称', '数据类型', '数据级别', '数据量', '涉及业务', '涉及系统', '处理活动']]
            for idx, data_item in enumerate(self.report_data['data_classification'], 1):
                data.append([
                    str(idx),
                    data_item.get('data_name', ''),
                    data_item.get('data_type', ''),
                    data_item.get('data_level', ''),
                    data_item.get('data_volume', ''),
                    data_item.get('involved_business', ''),
                    data_item.get('involved_system', ''),
                    data_item.get('processing_activities', '')
                ])
            table = Table(data, colWidths=[1*cm, 2*cm, 1.8*cm, 1.5*cm, 1.5*cm, 2*cm, 2*cm, 2.5*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
        else:
            story.append(Paragraph("暂无数据分类分级信息", normal_style))
        story.append(Spacer(1, 0.5*cm))

        # 5.1 数据资产调研情况
        story.append(PageBreak())
        story.append(Paragraph("5.1 数据资产调研情况", heading1_style))
        if self.report_data.get('data_asset_structured'):
            data = [['序号', '数据资产名称', '数据资产类型', '数据量级', '存储位置', '访问控制', '备份策略', '责任人']]
            for idx, data_item in enumerate(self.report_data['data_asset_structured'], 1):
                data.append([
                    str(idx),
                    data_item.get('asset_name', ''),
                    data_item.get('asset_type', ''),
                    data_item.get('data_scale', ''),
                    data_item.get('storage_location', ''),
                    data_item.get('access_control', ''),
                    data_item.get('backup_strategy', ''),
                    data_item.get('responsible_person', '')
                ])
            table = Table(data, colWidths=[1*cm, 2.5*cm, 2*cm, 1.5*cm, 2*cm, 2*cm, 2*cm, 1.5*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
        else:
            story.append(Paragraph("暂无结构化数据资产调研信息", normal_style))
        story.append(Spacer(1, 0.5*cm))

        # 六、数据处理活动情况
        story.append(PageBreak())
        story.append(Paragraph("六、数据处理活动情况", heading1_style))
        if self.report_data.get('data_activities'):
            data = [['序号', '活动类型', '活动描述', '涉及数据类型', '处理目的', '数据主体', '安全措施']]
            for idx, activity in enumerate(self.report_data['data_activities'], 1):
                data.append([
                    str(idx),
                    activity.get('activity_type', ''),
                    activity.get('activity_description', '')[:20] + '...',
                    activity.get('involved_data_types', ''),
                    activity.get('processing_purpose', '')[:15] + '...',
                    activity.get('data_subject', ''),
                    activity.get('security_measures', '')[:15] + '...'
                ])
            table = Table(data, colWidths=[1*cm, 1.8*cm, 2.5*cm, 2*cm, 2*cm, 2*cm, 2.5*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
        else:
            story.append(Paragraph("暂无数据处理活动信息", normal_style))
        story.append(Spacer(1, 0.5*cm))

        # 七、安全防护措施情况
        story.append(PageBreak())
        story.append(Paragraph("七、安全防护措施情况", heading1_style))
        if self.report_data.get('security_measures'):
            data = [['序号', '措施类别', '措施名称', '实施状态', '实施范围', '责任部门', '有效性评估']]
            for idx, measure in enumerate(self.report_data['security_measures'], 1):
                data.append([
                    str(idx),
                    measure.get('measure_category', ''),
                    measure.get('measure_name', ''),
                    measure.get('implementation_status', ''),
                    measure.get('implementation_scope', '')[:15] + '...',
                    measure.get('responsible_dept', ''),
                    measure.get('effectiveness_evaluation', '')[:15] + '...'
                ])
            table = Table(data, colWidths=[1*cm, 2*cm, 2.5*cm, 1.8*cm, 2*cm, 2*cm, 2.5*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
        else:
            story.append(Paragraph("暂无安全防护措施信息", normal_style))
        story.append(Spacer(1, 0.5*cm))

        # 八、调研访谈情况
        story.append(PageBreak())
        story.append(Paragraph("八、调研访谈情况", heading1_style))
        if self.report_data.get('interview_results'):
            interview_stats = self.report_data.get('interview_stats', {})
            
            # 访谈评估统计
            story.append(Paragraph("8.1 访谈评估统计", heading2_style))
            data = [['评估结果', '数量'],
                    ['符合', str(interview_stats.get('符合', 0))],
                    ['部分符合', str(interview_stats.get('部分符合', 0))],
                    ['不符合', str(interview_stats.get('不符合', 0))],
                    ['不适用', str(interview_stats.get('不适用', 0))]]
            table = Table(data, colWidths=[4*cm, 2*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
            story.append(Spacer(1, 0.3*cm))
            
            # 按大项分类统计
            story.append(Paragraph("8.2 按评估大项统计", heading2_style))
            category_stats = {}
            for result in self.report_data['interview_results']:
                major_cat = result.get('major_category', '未分类')
                if major_cat not in category_stats:
                    category_stats[major_cat] = {'符合': 0, '部分符合': 0, '不符合': 0, '不适用': 0}
                res = result.get('result', '不适用')
                if res in category_stats[major_cat]:
                    category_stats[major_cat][res] += 1
            
            data = [['评估大项', '符合', '部分符合', '不符合', '不适用']]
            for cat, stats_dict in category_stats.items():
                data.append([
                    cat,
                    str(stats_dict.get('符合', 0)),
                    str(stats_dict.get('部分符合', 0)),
                    str(stats_dict.get('不符合', 0)),
                    str(stats_dict.get('不适用', 0))
                ])
            table = Table(data, colWidths=[3*cm, 2*cm, 2*cm, 2*cm, 2*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
            story.append(Spacer(1, 0.3*cm))
            
            # 不符合和部分符合的详细说明
            non_compliant_results = [r for r in self.report_data['interview_results'] if r.get('result') in ['不符合', '部分符合']]
            if non_compliant_results:
                story.append(Paragraph("8.3 不符合/部分符合项详情", heading2_style))
                data = [['序号', '评估大项', '评估子项', '评估内容', '评估结果', '风险说明', '备注']]
                for idx, result in enumerate(non_compliant_results, 1):
                    data.append([
                        str(idx),
                        result.get('major_category', ''),
                        result.get('sub_category', ''),
                        result.get('content', '')[:30] + '...' if len(result.get('content', '')) > 30 else result.get('content', ''),
                        result.get('result', ''),
                        result.get('risk_description', '')[:30] + '...' if len(result.get('risk_description', '')) > 30 else result.get('risk_description', ''),
                        result.get('notes', '')[:20] + '...' if len(result.get('notes', '')) > 20 else result.get('notes', '')
                    ])
                table = Table(data, colWidths=[0.8*cm, 2*cm, 2*cm, 3*cm, 1.5*cm, 3*cm, 2*cm])
                table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                    ('FONTSIZE', (0, 0), (-1, -1), 10),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black),
                    ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ]))
                story.append(table)
        else:
            story.append(Paragraph("暂无调研访谈记录", normal_style))
        story.append(Spacer(1, 0.5*cm))

        # 九、安全事件情况
        story.append(PageBreak())
        story.append(Paragraph("九、安全事件情况", heading1_style))
        if self.report_data.get('security_incidents'):
            data = [['序号', '事件名称', '事件类型', '事件级别', '发生日期', '涉及数据类型', '处理结果']]
            for idx, incident in enumerate(self.report_data['security_incidents'], 1):
                data.append([
                    str(idx),
                    incident.get('incident_name', ''),
                    incident.get('incident_type', ''),
                    incident.get('incident_level', ''),
                    incident.get('incident_date', ''),
                    incident.get('affected_data_types', ''),
                    incident.get('incident_result', '')[:15] + '...'
                ])
            table = Table(data, colWidths=[1*cm, 2.5*cm, 2*cm, 1.8*cm, 2*cm, 2.5*cm, 2.5*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
        else:
            story.append(Paragraph("暂无安全事件记录", normal_style))
        story.append(Spacer(1, 0.5*cm))

        # 十一、风险评估情况
        story.append(PageBreak())
        story.append(Paragraph("十一、风险评估情况", heading1_style))

        story.append(Paragraph("11.1 风险总体情况", heading2_style))
        stats = self.report_data.get('risk_stats', {})
        story.append(Paragraph(f"本次评估共识别风险 {stats.get('total', 0)} 项，其中高风险 {stats.get('high', 0)} 项、"
                              f"中风险 {stats.get('medium', 0)} 项、低风险 {stats.get('low', 0)} 项。", normal_style))

        # 按风险维度分析
        risk_by_dimension = self.report_data.get('risk_by_dimension', {})
        if risk_by_dimension:
            story.append(Paragraph("11.2 风险维度分布", heading2_style))
            data = [['风险维度', '风险数量', '高风险', '中风险', '低风险']]
            for dim, dim_risks in risk_by_dimension.items():
                high_count = sum(1 for r in dim_risks if r.get('risk_level') == 'high')
                medium_count = sum(1 for r in dim_risks if r.get('risk_level') == 'medium')
                low_count = sum(1 for r in dim_risks if r.get('risk_level') == 'low')
                data.append([dim, str(len(dim_risks)), str(high_count), str(medium_count), str(low_count)])
            table = Table(data, colWidths=[4*cm, 2.5*cm, 2.5*cm, 2.5*cm, 2.5*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
            story.append(Spacer(1, 0.3*cm))

        story.append(Paragraph("11.3 风险详细列表", heading2_style))
        if self.report_data.get('risks'):
            data = [['序号', '风险维度', '风险类别', '风险等级', '危害程度', '可能性', '风险分值', '处置状态']]
            level_map = {'high': '高', 'medium': '中', 'low': '低', None: '未评估'}
            status_map = {'pending': '待处理', 'in_progress': '处理中', 'completed': '已完成', None: '未处置'}

            for idx, risk in enumerate(self.report_data['risks'], 1):
                data.append([
                    str(idx),
                    risk.get('risk_dimension', ''),
                    risk.get('risk_category', ''),
                    level_map.get(risk.get('risk_level'), '未评估'),
                    str(risk.get('hazard_level', 'N/A')),
                    str(risk.get('likelihood', 'N/A')),
                    str(risk.get('risk_score', 'N/A')),
                    status_map.get(risk.get('completion_status'), '未处置')
                ])

            table = Table(data, colWidths=[1.2*cm, 2.5*cm, 2.5*cm, 1.8*cm, 1.5*cm, 1.5*cm, 1.8*cm, 2*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
        story.append(Spacer(1, 0.5*cm))

        # 十二、风险处置建议
        story.append(PageBreak())
        story.append(Paragraph("十二、风险处置建议", heading1_style))
        if self.report_data.get('risks'):
            for idx, risk in enumerate(self.report_data['risks'], 1):
                if risk.get('disposal_measures'):
                    story.append(Paragraph(f"12.{idx} {risk.get('risk_category', '')}", heading2_style))
                    story.append(Paragraph(f"风险描述：{risk.get('risk_description', '')}", normal_style))
                    story.append(Paragraph(f"整改措施：{risk.get('disposal_measures', '')}", normal_style))
                    story.append(Paragraph(f"负责人：{risk.get('responsible_person', '未指定')}    "
                                          f"完成期限：{risk.get('deadline', '未设定')}    "
                                          f"优先级：{risk.get('priority', '中')}", normal_style))
                    story.append(Spacer(1, 0.3*cm))

        # 十三、评估结论
        story.append(PageBreak())
        story.append(Paragraph("十三、评估结论", heading1_style))

        story.append(Paragraph("13.1 总体评价", heading2_style))
        story.append(Paragraph("综合评估结果，被评估单位在数据安全管理、数据处理活动、数据安全技术和个人信息保护等方面存在不同程度的风险。"
                              "评估单位应高度重视数据安全风险，加快整改落实，持续完善数据安全管理体系。", normal_style))

        story.append(Paragraph("13.2 主要发现", heading2_style))
        story.append(Paragraph("本次评估发现的主要问题包括：", normal_style))
        findings = [
            '数据安全管理制度体系有待完善',
            '部分数据处理活动缺乏充分的安全保护措施',
            '数据安全技术防护措施需要加强',
            '个人信息保护机制需要进一步健全'
        ]
        for finding in findings:
            story.append(Paragraph(f"• {finding}", normal_style))

        story.append(Paragraph("13.3 改进建议", heading2_style))
        story.append(Paragraph("针对评估发现的问题，提出以下改进建议：", normal_style))
        suggestions = [
            '建立完善的数据安全管理制度体系，明确数据安全责任',
            '加强数据安全技术防护措施，提升安全防护能力',
            '定期开展数据安全培训，提高全员安全意识',
            '建立数据安全事件应急响应机制，提升应急处置能力',
            '持续跟踪风险处置进度，确保整改措施落实到位',
            '定期开展数据安全风险评估，持续改进数据安全管理水平'
        ]
        for suggestion in suggestions:
            story.append(Paragraph(f"• {suggestion}", normal_style))

        # 十四、附件 - 佐证材料
        story.append(PageBreak())
        story.append(Paragraph("十四、附件 - 佐证材料", heading1_style))
        
        # 获取所有访谈结果的佐证材料
        all_evidence = []
        if self.db and self.current_project_id:
            try:
                # 获取所有访谈结果
                interview_results = self.db.get_interview_results(self.current_project_id)
                for result in interview_results:
                    result_id = result.get('id')
                    if result_id:
                        materials = self.db.get_evidence_materials(result_id)
                        if materials:
                            # 获取评估项内容
                            item_content = result.get('content', '')
                            for material in materials:
                                all_evidence.append({
                                    'item_content': item_content,
                                    'file_name': material.get('file_name', ''),
                                    'file_size': material.get('file_size', 0),
                                    'upload_time': material.get('upload_time', ''),
                                })
            except Exception as e:
                print(f"获取佐证材料失败：{e}")
        
        if all_evidence:
            story.append(Paragraph(f"本次评估共上传佐证材料 {len(all_evidence)} 份，清单如下：", normal_style))
            story.append(Spacer(1, 0.3*cm))
            
            # 创建表格数据
            table_data = [['序号', '评估内容', '文件名', '文件大小', '上传时间']]
            
            for idx, evidence in enumerate(all_evidence, 1):
                # 格式化文件大小
                file_size = evidence['file_size']
                if file_size:
                    if file_size < 1024:
                        size_str = f"{file_size} B"
                    elif file_size < 1024 * 1024:
                        size_str = f"{file_size / 1024:.2f} KB"
                    else:
                        size_str = f"{file_size / (1024 * 1024):.2f} MB"
                else:
                    size_str = 'N/A'
                
                # 格式化上传时间
                upload_time = evidence['upload_time']
                if upload_time:
                    try:
                        if isinstance(upload_time, str):
                            time_str = upload_time.replace('T', ' ')[:19]
                        else:
                            time_str = str(upload_time)[:19]
                    except:
                        time_str = str(upload_time)
                else:
                    time_str = 'N/A'
                
                # 评估内容截断
                item_content = evidence['item_content']
                if len(item_content) > 50:
                    item_content = item_content[:50] + '...'
                
                table_data.append([
                    str(idx),
                    item_content,
                    evidence['file_name'],
                    size_str,
                    time_str
                ])
            
            # 创建表格
            table = Table(table_data, colWidths=[1.5*cm, 5*cm, 4*cm, 2.5*cm, 4*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('TEXTCOLOR', (0, 1), (-1, -1), colors.black),
                ('FONTNAME', (0, 1), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
            ]))
            story.append(table)
        else:
            story.append(Paragraph("暂无佐证材料。", normal_style))
        
        story.append(Spacer(1, 0.5*cm))

        # 生成 PDF
        doc.build(story)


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
