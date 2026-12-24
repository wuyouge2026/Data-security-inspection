"""
单机版数据安全风险评估软件 - 系统配置对话框（统一样式版）
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QTabWidget, QWidget, QSpinBox, QDoubleSpinBox,
    QMessageBox, QFormLayout, QScrollArea, QTextEdit, QFileDialog,
    QInputDialog
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
import logging
import os

logger = logging.getLogger("dsra.ui.system_config")
from . import ui_styles as styles


class SystemConfigDialog(QDialog):
    """系统配置对话框"""

    def __init__(self, db_manager, current_user, parent=None):
        """初始化系统配置对话框

        Args:
            db_manager: 数据库管理器
            current_user: 当前用户
            parent: 父窗口
        """
        super().__init__(parent)

        self.db = db_manager
        self.current_user = current_user

        self.setWindowTitle("系统配置")
        self.setMinimumSize(600, 500)
        self._init_ui()
        self._load_config()

    def _init_ui(self):
        """初始化用户界面"""
        layout = QVBoxLayout()
        layout.setSpacing(10)

        # 创建选项卡
        tab_widget = QTabWidget()

        # 风险等级配置选项卡
        risk_config_tab = QWidget()
        self._init_risk_config_tab(risk_config_tab)
        tab_widget.addTab(risk_config_tab, "风险等级配置")

        # 日志配置选项卡
        log_config_tab = QWidget()
        self._init_log_config_tab(log_config_tab)
        tab_widget.addTab(log_config_tab, "日志配置")

        # 数据加密配置选项卡
        encryption_config_tab = QWidget()
        self._init_encryption_config_tab(encryption_config_tab)
        tab_widget.addTab(encryption_config_tab, "数据加密配置")

        # 报告模板托管（N10）
        report_tpl_tab = QWidget()
        self._init_report_template_tab(report_tpl_tab)
        tab_widget.addTab(report_tpl_tab, "报告模板")

        # 工具与诊断（N5 健康诊断 / F 备份校验 / N9 基线对比）
        diag_tab = QWidget()
        self._init_diagnostics_tab(diag_tab)
        tab_widget.addTab(diag_tab, "工具与诊断")

        layout.addWidget(tab_widget)

        # 按钮布局
        button_layout = QHBoxLayout()
        button_layout.addStretch()

        save_btn = QPushButton("保存配置")
        save_btn.setMinimumWidth(100)
        save_btn.clicked.connect(self._save_config)
        button_layout.addWidget(save_btn)

        cancel_btn = QPushButton("取消")
        cancel_btn.setMinimumWidth(100)
        cancel_btn.clicked.connect(self.reject)
        button_layout.addWidget(cancel_btn)

        layout.addLayout(button_layout)
        self.setLayout(layout)

    def _init_risk_config_tab(self, tab_widget):
        """初始化风险等级配置选项卡

        Args:
            tab_widget: 选项卡部件
        """
        layout = QVBoxLayout()

        # 标题
        title = QLabel("风险等级阈值配置")
        title.setFont(QFont("Microsoft YaHei UI", 12, QFont.Weight.Bold))
        title.setStyleSheet(
            f"color: {styles.COLORS['text_primary']};"
        )
        layout.addWidget(title)

        # 表单布局
        form_layout = QFormLayout()

        # 高风险阈值
        self.high_risk_threshold = QDoubleSpinBox()
        self.high_risk_threshold.setRange(1, 25)
        self.high_risk_threshold.setSuffix(" 分")
        form_layout.addRow("高风险阈值:", self.high_risk_threshold)

        # 中风险阈值
        self.medium_risk_threshold = QDoubleSpinBox()
        self.medium_risk_threshold.setRange(1, 25)
        self.medium_risk_threshold.setSuffix(" 分")
        form_layout.addRow("中风险阈值:", self.medium_risk_threshold)

        # 低风险阈值
        self.low_risk_threshold = QDoubleSpinBox()
        self.low_risk_threshold.setRange(1, 25)
        self.low_risk_threshold.setSuffix(" 分")
        form_layout.addRow("低风险阈值:", self.low_risk_threshold)

        layout.addLayout(form_layout)

        # 说明
        note = QLabel("\n说明: 风险得分 = 危害程度 × 发生可能性（1-25 分制），"
                      "得分 ≥ 高风险阈值为高风险，≥ 中风险阈值为中风险，"
                      "其余为低风险。默认阈值：高 15 / 中 6。")
        note.setWordWrap(True)
        note.setStyleSheet(f"color: {styles.COLORS['text_secondary']};")
        layout.addWidget(note)

        layout.addStretch()
        tab_widget.setLayout(layout)

    def _init_log_config_tab(self, tab_widget):
        """初始化日志配置选项卡

        Args:
            tab_widget: 选项卡部件
        """
        layout = QVBoxLayout()

        # 标题
        title = QLabel("日志保留配置")
        title.setFont(QFont("Microsoft YaHei UI", 12, QFont.Weight.Bold))
        title.setStyleSheet(
            f"color: {styles.COLORS['text_primary']};"
        )
        layout.addWidget(title)

        # 表单布局
        form_layout = QFormLayout()

        # 日志保留天数
        self.log_retention_days = QSpinBox()
        self.log_retention_days.setRange(7, 3650)  # 7天到10年
        self.log_retention_days.setSuffix(" 天")
        form_layout.addRow("日志保留天数:", self.log_retention_days)

        layout.addLayout(form_layout)

        # 说明
        note = QLabel("\n说明: 系统会自动清理超过保留天数的日志记录。")
        note.setWordWrap(True)
        note.setStyleSheet("color: gray;")
        layout.addWidget(note)

        layout.addStretch()
        tab_widget.setLayout(layout)

    def _init_encryption_config_tab(self, tab_widget):
        """初始化数据加密配置选项卡

        Args:
            tab_widget: 选项卡部件
        """
        layout = QVBoxLayout()

        # 标题
        title = QLabel("数据加密配置")
        title.setFont(QFont("Microsoft YaHei UI", 12, QFont.Weight.Bold))
        title.setStyleSheet(
            f"color: {styles.COLORS['text_primary']};"
        )
        layout.addWidget(title)

        # 当前状态（整改 R2b：如实描述；整改 R2a：密钥由 data/evidence.key 自动管理）
        encryption_status = QLabel(
            "当前状态: 佐证材料文件已 AES-256-CBC 加密存储（随机主密钥 + 每文件随机盐）；"
            "数据库文件未加密"
        )
        encryption_status.setWordWrap(True)
        encryption_status.setStyleSheet(
            f"color: {styles.COLORS['success']}; font-weight: bold; "
            f"background-color: {styles.COLORS['success_light']}; "
            f"border: 1px solid #A7F3D0; border-radius: 6px; padding: 10px;"
        )
        layout.addWidget(encryption_status)

        # 密钥文件信息（只读展示，密钥自动生成与管理，无需用户输入）
        import os as _os
        from utils import EvidenceFileUtil as _EvidenceFileUtil
        key_path = _EvidenceFileUtil._key_file_path()
        key_state = "已生成" if _os.path.exists(key_path) else "首次使用证据加密时自动生成"
        key_info = QLabel(f"证据主密钥文件：{key_path}\n状态：{key_state}")
        key_info.setWordWrap(True)
        layout.addWidget(key_info)

        # 数据维护（整改 B1：孤立证据清理入口，对齐 Go System.vue cleanupOrphans）
        cleanup_row = QHBoxLayout()
        self.cleanup_btn = QPushButton("清理孤立证据文件（超过 7 天且未被数据库引用）")
        self.cleanup_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.cleanup_btn.clicked.connect(self._on_cleanup_orphans)
        cleanup_row.addWidget(self.cleanup_btn)
        cleanup_row.addStretch()
        layout.addLayout(cleanup_row)
        self.cleanup_result = QLabel("")
        self.cleanup_result.setWordWrap(True)
        self.cleanup_result.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        layout.addWidget(self.cleanup_result)

        # 说明
        note = QLabel("""
        <p><b>注意事项:</b></p>
        <ul>
            <li>证据主密钥文件 data/evidence.key 请随数据一同备份；丢失后已加密证据将无法查看</li>
            <li>历史版本（DSRA-ENC1）加密的证据文件仍可正常查看</li>
            <li>请勿将密钥文件与加密证据一同外发</li>
        </ul>
        """)
        note.setWordWrap(True)
        note.setStyleSheet("color: gray;")
        layout.addWidget(note)

        layout.addStretch()
        tab_widget.setLayout(layout)

    def _load_config(self):
        """加载现有配置"""
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()

            # 加载风险等级阈值
            cursor.execute("SELECT config_key, config_value FROM system_config WHERE config_key LIKE '%risk%'")
            configs = {row['config_key']: row['config_value'] for row in cursor.fetchall()}

            self.high_risk_threshold.setValue(float(configs.get('high_risk_threshold', 15)))
            self.medium_risk_threshold.setValue(float(configs.get('medium_risk_threshold', 6)))
            self.low_risk_threshold.setValue(float(configs.get('low_risk_threshold', 1)))

            # 加载日志保留天数
            cursor.execute("SELECT config_value FROM system_config WHERE config_key = 'log_retention_days'")
            row = cursor.fetchone()
            self.log_retention_days.setValue(int(row['config_value']) if row else 365)

            # N10：报告模板配置
            cursor.execute(
                "SELECT config_key, config_value FROM system_config "
                "WHERE config_key LIKE 'report_%'")
            tpl = {r['config_key']: (r['config_value'] or "")
                   for r in cursor.fetchall()}
            self.report_org_edit.setText(tpl.get('report_org_name', ''))
            self.report_header_edit.setText(tpl.get('report_header_text', ''))
            self.report_footer_edit.setText(tpl.get('report_footer_text', ''))
            self.report_contact_edit.setText(tpl.get('report_contact', ''))
            self.report_conf_edit.setText(
                tpl.get('report_confidential_text', '机密 · 仅限授权使用'))
            self.report_logo_edit.setText(tpl.get('report_logo_path', ''))

            self.db._close_conn(conn)
        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            logger.warning("加载配置失败：%s", e)

    def _save_config(self):
        """保存配置"""
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()

            # 保存风险等级阈值
            configs = [
                ('high_risk_threshold', str(self.high_risk_threshold.value())),
                ('medium_risk_threshold', str(self.medium_risk_threshold.value())),
                ('low_risk_threshold', str(self.low_risk_threshold.value())),
                ('log_retention_days', str(self.log_retention_days.value())),
                ('report_org_name', self.report_org_edit.text().strip()),
                ('report_header_text', self.report_header_edit.text().strip()),
                ('report_footer_text', self.report_footer_edit.text().strip()),
                ('report_contact', self.report_contact_edit.text().strip()),
                ('report_confidential_text', self.report_conf_edit.text().strip()),
                ('report_logo_path', self.report_logo_edit.text().strip()),
            ]

            # 整改 R9：description 列传入实际描述，而非误写入 CURRENT_TIMESTAMP
            config_descriptions = {
                'high_risk_threshold': '高风险阈值（乘积法 1-25 分制）',
                'medium_risk_threshold': '中风险阈值（乘积法 1-25 分制）',
                'low_risk_threshold': '低风险阈值（乘积法 1-25 分制）',
                'log_retention_days': '操作日志保留天数',
                'report_org_name': '报告封面编制单位',
                'report_header_text': '报告页眉文案',
                'report_footer_text': '报告封底/声明文案',
                'report_contact': '报告联系方式',
                'report_confidential_text': '报告密级标注（默认 机密 · 仅限授权使用）',
                'report_logo_path': '报告封面 Logo 图片路径',
            }
            for config_key, config_value in configs:
                cursor.execute('''
                    INSERT OR REPLACE INTO system_config (config_key, config_value, description)
                    VALUES (?, ?, ?)
                ''', (config_key, config_value, config_descriptions.get(config_key, '')))

            conn.commit()
            self.db._close_conn(conn)

            # 记录操作日志
            user_id = getattr(self.current_user, 'id', None) if self.current_user else None
            if user_id:
                self.db.log_operation(
                    user_id,
                    'update',
                    'system_config',
                    '更新系统配置',
                    'success'
                )

            QMessageBox.information(self, "成功", "系统配置已保存")
            self.accept()

        except Exception as e:
            if 'conn' in locals():
                conn.rollback()
                self.db._close_conn(conn)

            QMessageBox.critical(self, "错误", f"保存配置失败:\n{str(e)}")

    def _on_cleanup_orphans(self):
        """整改 B1：清理 evidence 目录中数据库不再引用的孤儿文件"""
        reply = QMessageBox.question(
            self, "确认清理",
            "将删除 evidence 目录中超过 7 天且未被数据库引用的孤立文件，\n"
            "被引用的历史证据文件不受影响。是否继续？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            result = self.db.cleanup_temp_files(days_old=7)
        except Exception as e:
            QMessageBox.critical(self, "错误", f"清理失败：{e}")
            return
        removed = result.get("removed", 0) if isinstance(result, dict) else 0
        kept = result.get("kept", 0) if isinstance(result, dict) else 0
        self.cleanup_result.setText(f"清理完成：删除 {removed} 个孤立文件，保留 {kept} 个在库文件")

    # ------------------------------------------------------------------
    # N10 报告模板
    # ------------------------------------------------------------------
    def _init_report_template_tab(self, tab):
        layout = QVBoxLayout()
        form = QFormLayout()
        self.report_org_edit = QLineEdit()
        self.report_org_edit.setPlaceholderText("如：XX 安全服务有限公司")
        self.report_header_edit = QLineEdit()
        self.report_header_edit.setPlaceholderText("页眉文案（留空则不显示）")
        self.report_footer_edit = QLineEdit()
        self.report_footer_edit.setPlaceholderText("封底/声明补充文案（可选）")
        self.report_contact_edit = QLineEdit()
        self.report_contact_edit.setPlaceholderText("如：安全服务部 010-XXXXXXXX")
        self.report_conf_edit = QLineEdit()
        self.report_conf_edit.setPlaceholderText("机密 · 仅限授权使用")
        logo_row = QHBoxLayout()
        self.report_logo_edit = QLineEdit()
        self.report_logo_edit.setPlaceholderText("Logo 图片路径（png/jpg，可留空）")
        self.report_logo_edit.setStyleSheet(styles.LINE_EDIT_STYLE)
        logo_btn = QPushButton("选择…")
        logo_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        logo_btn.clicked.connect(self._pick_logo)
        logo_row.addWidget(self.report_logo_edit, 1)
        logo_row.addWidget(logo_btn)
        for w in (self.report_org_edit, self.report_header_edit,
                  self.report_footer_edit, self.report_contact_edit,
                  self.report_conf_edit):
            w.setStyleSheet(styles.LINE_EDIT_STYLE)
        form.addRow("编制单位:", self.report_org_edit)
        form.addRow("页眉文案:", self.report_header_edit)
        form.addRow("封底文案:", self.report_footer_edit)
        form.addRow("联系方式:", self.report_contact_edit)
        form.addRow("密级标注:", self.report_conf_edit)
        form.addRow("封面 Logo:", logo_row)
        layout.addLayout(form)
        tip = QLabel("上述配置在导出 Word/PDF 时生效（封面/页眉/密级标注）。")
        tip.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        layout.addWidget(tip)
        layout.addStretch()
        tab.setLayout(layout)

    # ------------------------------------------------------------------
    # N5 健康诊断 / F 备份抽样校验 / N9 基线快照对比
    # ------------------------------------------------------------------
    def _init_diagnostics_tab(self, tab):
        layout = QVBoxLayout()
        row = QHBoxLayout()
        diag_btn = QPushButton("运行健康诊断")
        diag_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        diag_btn.clicked.connect(self._on_diagnostics)
        row.addWidget(diag_btn)
        backup_btn = QPushButton("校验备份文件…")
        backup_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        backup_btn.clicked.connect(self._on_verify_backup)
        row.addWidget(backup_btn)
        snap_btn = QPushButton("创建评估快照")
        snap_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        snap_btn.clicked.connect(self._on_create_snapshot)
        row.addWidget(snap_btn)
        diff_btn = QPushButton("对比最近两次快照")
        diff_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        diff_btn.clicked.connect(self._on_diff_snapshots)
        row.addWidget(diff_btn)
        self.export_diff_btn = QPushButton("导出对比 Excel")
        self.export_diff_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.export_diff_btn.setEnabled(False)
        self.export_diff_btn.clicked.connect(self._on_export_diff)
        row.addWidget(self.export_diff_btn)
        row.addStretch()
        layout.addLayout(row)

        row2 = QHBoxLayout()
        rulepack_btn = QPushButton("导入规则包…")
        rulepack_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        rulepack_btn.clicked.connect(self._on_import_rulepack)
        row2.addWidget(rulepack_btn)
        rollback_btn = QPushButton("回滚规则包")
        rollback_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        rollback_btn.clicked.connect(self._on_rollback_rulepack)
        row2.addWidget(rollback_btn)
        keygen_btn = QPushButton("生成签名密钥对…")
        keygen_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        keygen_btn.clicked.connect(self._on_generate_rulepack_key)
        row2.addWidget(keygen_btn)
        policy_btn = QPushButton("导出策略模板…")
        policy_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        policy_btn.clicked.connect(self._on_export_policy)
        row2.addWidget(policy_btn)
        matrix_btn = QPushButton("导出通信矩阵…")
        matrix_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        matrix_btn.clicked.connect(self._on_export_matrix)
        row2.addWidget(matrix_btn)
        dbprot_btn = QPushButton("数据库保护诊断")
        dbprot_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        dbprot_btn.clicked.connect(self._on_db_protection)
        row2.addWidget(dbprot_btn)
        row2.addStretch()
        layout.addLayout(row2)

        self.diag_output = QTextEdit()
        self.diag_output.setReadOnly(True)
        self.diag_output.setStyleSheet(styles.TEXT_EDIT_STYLE)
        self.diag_output.setPlaceholderText("点击“运行健康诊断”查看引擎、密钥、规则包与数据库状态")
        layout.addWidget(self.diag_output)
        tab.setLayout(layout)

    def _on_diagnostics(self):
        import os as _os
        lines = []
        try:
            from config import VERSION, PROJECT_NAME
            lines.append(f"软件：{PROJECT_NAME} v{VERSION}")
        except Exception:
            pass
        try:
            db_path = getattr(self.db, "db_path", "")
            lines.append(f"数据库：{db_path}（{_os.path.getsize(db_path)} 字节）")
            conn = self.db._get_connection()
            try:
                mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
                lines.append(f"journal_mode：{mode}")
                for table, label in (("projects", "项目"), ("evidence_findings", "证据发现"),
                                     ("risks", "风险"), ("interview_results", "访谈结果"),
                                     ("db_credentials", "数据库凭据")):
                    try:
                        cnt = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                        lines.append(f"{label}（{table}）：{cnt}")
                    except Exception:
                        lines.append(f"{label}（{table}）：不可用")
            finally:
                self.db._close_conn(conn)
        except Exception as e:
            lines.append(f"数据库检查失败：{e}")
        try:
            from utils import EvidenceFileUtil
            key_path = EvidenceFileUtil._key_file_path()
            lines.append(f"证据主密钥：{'存在' if _os.path.exists(key_path) else '缺失'}"
                         f"（{key_path}）")
        except Exception as e:
            lines.append(f"主密钥检查失败：{e}")
        try:
            import nvd_engine
            from tech_check_engine import load_rule_sets, get_rules_dir
            problems = nvd_engine.verify_rules_pack(get_rules_dir(), load_rule_sets)
            lines.append("规则包完整性：" + ("通过" if not problems
                                            else "异常 " + "；".join(problems[:3])))
        except Exception as e:
            lines.append(f"规则包校验失败：{e}")
        try:
            data_dir = _os.path.join(_os.path.dirname(getattr(self.db, "db_path", "")), "backups")
            if _os.path.isdir(data_dir):
                files = [f for f in _os.listdir(data_dir)]
                lines.append(f"备份目录：{data_dir}（{len(files)} 个文件）")
            else:
                lines.append("备份目录：不存在（尚无迁移备份）")
        except Exception as e:
            lines.append(f"备份目录检查失败：{e}")
        self.diag_output.setPlainText("\n".join(lines))

    def _on_verify_backup(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "选择备份文件", "", "所有文件 (*)")
        if not path:
            return
        try:
            from backup_verify import verify_backup_file
            result = verify_backup_file(path)
        except Exception as e:
            QMessageBox.critical(self, "校验失败", str(e))
            return
        lines = [f"文件：{result['path']}",
                 f"格式：{result['format']}  大小：{result['size']} 字节",
                 f"SHA-256：{result['sha256']}",
                 "检查项："] + [f"  ✓ {c}" for c in result["checks"]]
        if result["issues"]:
            lines.append("问题：")
            lines += [f"  ✗ {i}" for i in result["issues"]]
        lines.append("结论：" + ("可用（完整性/可用性校验通过）" if result["ok"]
                                 else "存在风险（详见问题列表）"))
        self.diag_output.setPlainText("\n".join(lines))
        QMessageBox.information(self, "备份文件校验",
                               "校验通过" if result["ok"] else "校验发现问题，详见诊断输出")

    def _collect_snapshot_payload(self):
        payload = {}
        try:
            import snapshot_compare
            payload["records"] = snapshot_compare.collect_records(
                self.db, self._current_project_id())
        except Exception as e:
            logger.warning("快照记录采集失败：%s", e)
        conn = self.db._get_connection()
        try:
            for table in ("projects", "interview_results", "risks",
                          "evidence_findings", "data_asset_structured",
                          "tech_check_results", "report_history",
                          "db_credentials", "nvd_cves"):
                try:
                    payload[table] = conn.execute(
                        f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                except Exception:
                    payload[table] = -1
        finally:
            self.db._close_conn(conn)
        return payload

    def _current_project_id(self):
        parent = self.parent()
        pid = getattr(parent, "current_project_id", None) if parent else None
        if pid:
            return pid
        try:
            return self.db._get_current_project_id()
        except Exception:
            return None

    def _on_create_snapshot(self):
        project_id = self._current_project_id()
        if not project_id:
            QMessageBox.warning(self, "提示", "请在基础信息中选择项目后再创建快照")
            return
        try:
            payload = self._collect_snapshot_payload()
            snap_id = self.db.create_assessment_snapshot(
                project_id, f"快照 {len(payload)} 项",
                payload, getattr(self.current_user, "id", None))
        except Exception as e:
            QMessageBox.critical(self, "创建失败", str(e))
            return
        summary = "\n".join(
            f"  {k}: {'记录 ' + str(len(v)) + ' 条' if isinstance(v, (list, dict)) else v}"
            for k, v in payload.items())
        self.diag_output.setPlainText(f"已创建评估快照 #{snap_id}\n{summary}")
        QMessageBox.information(self, "快照已创建", f"快照 #{snap_id} 已保存")

    @staticmethod
    def _fmt_payload(payload):
        return "\n".join(f"  {k}: {v}" for k, v in payload.items())

    def _on_diff_snapshots(self):
        project_id = self._current_project_id()
        if not project_id:
            QMessageBox.warning(self, "提示", "请在基础信息中选择项目")
            return
        snaps = self.db.list_assessment_snapshots(project_id, limit=2)
        if len(snaps) < 2:
            QMessageBox.information(self, "提示", "至少需要两次快照才能对比")
            return
        newest = self.db.get_assessment_snapshot(snaps[0]["id"])
        older = self.db.get_assessment_snapshot(snaps[1]["id"])
        old_payload = older.get("payload_obj") or {}
        new_payload = newest.get("payload_obj") or {}
        lines = []
        # D：记录级差异（新增/删除/变更）
        if old_payload.get("records") is not None and new_payload.get("records") is not None:
            import snapshot_compare
            diff = snapshot_compare.diff_records(old_payload["records"],
                                                 new_payload["records"])
            self._last_diff = diff
            self.export_diff_btn.setEnabled(True)
            s = diff["summary"]
            lines.append(f"快照 #{older['id']} → #{newest['id']}："
                         f"新增 {s['added']} / 删除 {s['removed']} / 变更 {s['changed']}")
            for section, data in diff["sections"].items():
                if not (data["added"] or data["removed"] or data["changed"]):
                    continue
                lines.append(f"  {data['title']}：新增 {len(data['added'])}、"
                             f"删除 {len(data['removed'])}、变更 {len(data['changed'])}")
                for rec in data["added"][:3]:
                    lines.append(f"    + {str(rec)[:120]}")
                for rec in data["changed"][:2]:
                    lines.append(f"    ~ {str(rec['new'])[:120]}")
        else:
            # 兼容计数型旧快照
            diffs = self.db.diff_snapshots(old_payload, new_payload)
            self._last_diff = None
            self.export_diff_btn.setEnabled(False)
            if not diffs:
                lines.append("两次快照无差异")
            else:
                lines.append(f"快照 #{older['id']} → #{newest['id']} 计数差异：")
                for d in diffs:
                    delta = d.get("delta")
                    lines.append(f"  {d['key']}: {d['old']} → {d['new']}"
                                 + (f"（{delta:+d}）" if isinstance(delta, int) else ""))
        self.diag_output.setPlainText("\n".join(lines))

    def _on_export_diff(self):
        diff = getattr(self, "_last_diff", None)
        if not diff:
            QMessageBox.information(self, "提示", "请先执行记录级快照对比")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "导出对比结果", "基线对比.xlsx", "Excel (*.xlsx)")
        if not path:
            return
        try:
            import snapshot_compare
            snapshot_compare.write_compare_xlsx(diff, path)
            QMessageBox.information(self, "导出完成", path)
        except Exception as e:
            QMessageBox.critical(self, "导出失败", str(e))


    # ------------------------------------------------------------------
    # E/F/H/I：规则包、策略、通信矩阵、数据库保护
    # ------------------------------------------------------------------
    def _pick_logo(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "选择 Logo 图片", "", "图片 (*.png *.jpg *.jpeg *.bmp)")
        if path:
            self.report_logo_edit.setText(path)

    @staticmethod
    def _rules_dir():
        try:
            from tech_check_engine import get_rules_dir
            return get_rules_dir()
        except Exception:
            return os.path.join(os.getcwd(), "rules")

    def _on_import_rulepack(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "选择规则包", "", "规则包 (*.zip);;所有文件 (*)")
        if not path:
            return
        try:
            import rule_package
            result = rule_package.install_package(path, self._rules_dir())
        except Exception as e:
            QMessageBox.critical(self, "安装失败", str(e))
            return
        self.diag_output.setPlainText(
            f"规则包安装成功：{result['name']} v{result['version']}\n"
            f"文件：{'、'.join(result['files'])}\n"
            f"备份：{result['backup_dir']}\n公钥：{result['public_key']}")
        QMessageBox.information(self, "安装成功",
                                f"{result['name']} v{result['version']} 已激活")

    def _on_rollback_rulepack(self):
        try:
            import rule_package
            status = rule_package.package_status(self._rules_dir())
        except Exception as e:
            QMessageBox.critical(self, "读取状态失败", str(e))
            return
        active = status.get("active")
        if not active:
            QMessageBox.information(self, "提示", "没有可回滚的规则包安装记录")
            return
        reply = QMessageBox.question(
            self, "确认回滚",
            f"将回滚规则包 {active.get('name')} v{active.get('version')}，"
            "恢复安装前文件。是否继续？")
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            result = rule_package.rollback(self._rules_dir())
        except Exception as e:
            QMessageBox.critical(self, "回滚失败", str(e))
            return
        self.diag_output.setPlainText(
            f"已回滚：恢复 {len(result['restored'])} 个文件，"
            f"移除 {len(result['removed'])} 个文件")
        QMessageBox.information(self, "回滚完成", "规则文件已恢复到安装前状态")

    def _on_generate_rulepack_key(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "保存私钥", "rulepack_private.pem", "PEM (*.pem)")
        if not path:
            return
        public_path = os.path.splitext(path)[0] + "_public.pem"
        try:
            import rule_package
            result = rule_package.generate_keypair(path, public_path)
        except Exception as e:
            QMessageBox.critical(self, "生成失败", str(e))
            return
        self.diag_output.setPlainText(
            f"私钥：{result['private']}\n公钥：{result['public']}\n"
            "请将公钥部署到 rules/rulepack_public.pem 作为信任锚。")
        QMessageBox.information(self, "密钥已生成",
                                "请妥善保管私钥；公钥用于规则包验签")

    def _on_export_policy(self):
        try:
            import policy_engine
            names = [t["name"] for t in policy_engine.list_templates()]
            name, ok = QInputDialog.getItem(
                self, "选择策略模板", "模板：", names, 0, False)
            if not ok:
                return
            policy = next(t for t in policy_engine.list_templates()
                          if t["name"] == name)
        except Exception as e:
            QMessageBox.critical(self, "读取模板失败", str(e))
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "导出策略", "policy.json", "JSON (*.json)")
        if not path:
            return
        try:
            policy_engine.export_policy(policy, path)
            self.diag_output.setPlainText(f"策略已导出：{path}\n模板：{name}")
            QMessageBox.information(self, "导出完成", path)
        except Exception as e:
            QMessageBox.critical(self, "导出失败", str(e))

    def _on_export_matrix(self):
        project_id = self._current_project_id()
        if not project_id:
            QMessageBox.warning(self, "提示", "请先在基础信息中选择项目")
            return
        try:
            import comm_matrix
            matrix = comm_matrix.build_matrix(self.db, project_id)
        except Exception as e:
            QMessageBox.critical(self, "生成失败", str(e))
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "导出通信矩阵", "通信矩阵.xlsx", "Excel (*.xlsx)")
        if not path:
            return
        try:
            comm_matrix.write_matrix_xlsx(matrix, path)
        except Exception as e:
            QMessageBox.critical(self, "导出失败", str(e))
            return
        self.diag_output.setPlainText(matrix["summary"] + f"\n文件：{path}")
        QMessageBox.information(self, "导出完成", path)

    def _on_db_protection(self):
        try:
            import db_protection
            from utils import EvidenceFileUtil
            info = db_protection.diagnose(
                getattr(self.db, "db_path", ""),
                EvidenceFileUtil._key_file_path())
        except Exception as e:
            QMessageBox.critical(self, "诊断失败", str(e))
            return
        lines = [info["summary"], ""]
        for c in info["checks"]:
            lines.append(f"[{'OK' if c['ok'] else 'WARN'}] {c['item']}：{c['detail']}")
        if info["recommendations"]:
            lines.append("")
            lines.append("建议：")
            lines.extend(f"  - {r}" for r in info["recommendations"])
        self.diag_output.setPlainText("\n".join(lines))

    def _load_config_more(self):
        pass
