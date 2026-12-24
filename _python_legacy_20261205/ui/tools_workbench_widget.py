# -*- coding: utf-8 -*-
"""技术核查工作台（独立运行入口 · GUI，P0-1）。

要点：
    - 不依赖评估流程：默认“临时会话”，不选项目也能跑，结果可直接导出
    - 勾选“写入当前项目”时，结果进入 evidence_findings 并由 tool_runs 留痕
    - 每个工具页均提供：输入 → 执行 → 结果摘要 → 导出(JSON/CSV/XLSX) → 单工具报告
"""
import os
from datetime import datetime

from PyQt6.QtCore import QThread, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QLineEdit,
    QCheckBox, QComboBox, QSpinBox, QTabWidget, QTableWidget, QTableWidgetItem,
    QHeaderView, QAbstractItemView, QFileDialog, QMessageBox, QTextEdit,
    QScrollArea, QFrame, QInputDialog
)

import tool_orchestrator
import tool_runtime
from utils import CredentialVault
from . import ui_styles as styles
from .layerb_panel import LayerBPanel


class ToolTaskWorker(QThread):
    done = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn

    def run(self):
        try:
            self.done.emit(self.fn())
        except Exception as e:  # noqa: BLE001
            self.failed.emit(str(e))


class ToolsWorkbenchWidget(QWidget):
    """技术核查工作台（admin）。"""

    def __init__(self, db_manager, current_user, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None
        self._worker = None
        self._last_result = None
        self._init_ui()
        self.refresh()

    # ------------------------------------------------------------------
    def _card(self):
        card = QWidget()
        card.setStyleSheet(f"background-color: {styles.COLORS['white']}; "
                           "border-radius: 8px; padding: 12px;")
        return card, QVBoxLayout(card)

    def _init_ui(self):
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(styles.SCROLL_STYLE)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        head = QLabel("技术核查工作台")
        head.setFont(QFont("Microsoft YaHei", 15, QFont.Weight.Bold))
        head.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        layout.addWidget(head)

        hint = QLabel("各工具可脱离评估流程独立运行：默认临时会话（不落库），"
                      "可随时导出 JSON/CSV/XLSX 与单工具报告；填写授权凭证后写入运行审计。")
        hint.setWordWrap(True)
        hint.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        layout.addWidget(hint)

        # 公共参数
        common_card, lc = self._card()
        row = QHBoxLayout()
        row.addWidget(QLabel("授权凭证:"))
        self.auth_edit = QLineEdit()
        self.auth_edit.setPlaceholderText("如：授权书编号 / 工单号（写入运行审计）")
        self.auth_edit.setStyleSheet(styles.LINE_EDIT_STYLE)
        row.addWidget(self.auth_edit, 1)
        row.addWidget(QLabel("操作人:"))
        self.operator_edit = QLineEdit()
        self.operator_edit.setPlaceholderText("姓名/工号")
        self.operator_edit.setStyleSheet(styles.LINE_EDIT_STYLE)
        row.addWidget(self.operator_edit, 1)
        self.save_to_project = QCheckBox("写入当前项目（证据草稿）")
        row.addWidget(self.save_to_project)
        lc.addLayout(row)

        prow = QHBoxLayout()
        prow.addWidget(QLabel("策略文件:"))
        self.policy_edit = QLineEdit()
        self.policy_edit.setPlaceholderText(
            "检查策略 JSON（可选，系统配置可导出模板；套用端口/采样/并发/威胁窗口等）")
        self.policy_edit.setStyleSheet(styles.LINE_EDIT_STYLE)
        prow.addWidget(self.policy_edit, 1)
        pbtn = QPushButton("选择…")
        pbtn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        pbtn.clicked.connect(self._pick_policy)
        prow.addWidget(pbtn)
        lc.addLayout(prow)

        self.tabs = QTabWidget()
        lc.addWidget(self.tabs)
        layout.addWidget(common_card)

        self._build_scan_tab()
        self._build_db_tab()
        self._build_api_tab()
        self._build_outbound_tab()
        self._build_pcap_tab()
        self._build_backup_tab()
        self._build_runs_tab()
        self._build_env_tab()

        # 结果摘要 + 导出
        result_card, lr = self._card()
        lr.addWidget(QLabel("最近一次执行结果"))
        self.result_view = QTextEdit()
        self.result_view.setReadOnly(True)
        self.result_view.setStyleSheet(styles.TEXT_EDIT_STYLE)
        self.result_view.setMinimumHeight(140)
        lr.addWidget(self.result_view)
        act = QHBoxLayout()
        self.export_btn = QPushButton("导出结果（JSON/CSV/XLSX）")
        self.export_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.export_btn.setEnabled(False)
        self.export_btn.clicked.connect(self._on_export)
        act.addWidget(self.export_btn)
        self.report_btn = QPushButton("生成单工具报告")
        self.report_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.report_btn.setEnabled(False)
        self.report_btn.clicked.connect(self._on_report)
        act.addWidget(self.report_btn)
        self.evi_btn = QPushButton("生成取证包(.evi)")
        self.evi_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.evi_btn.setEnabled(False)
        self.evi_btn.clicked.connect(self._on_evi)
        act.addWidget(self.evi_btn)
        self.status_label = QLabel("")
        self.status_label.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        act.addWidget(self.status_label, 1)
        lr.addLayout(act)
        layout.addWidget(result_card)
        layout.addStretch()

        scroll.setWidget(container)
        outer.addWidget(scroll)

    # ------------------------------------------------------------------
    # 各工具页
    # ------------------------------------------------------------------
    def _tab(self, title, builder):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 8, 0, 8)
        builder(lay)
        self.tabs.addTab(page, title)
        return page

    def _row(self, lay, *widgets):
        row = QHBoxLayout()
        for w in widgets:
            if isinstance(w, str):
                row.addWidget(QLabel(w))
            else:
                row.addWidget(w, 1)
        lay.addLayout(row)
        return row

    def _build_scan_tab(self):
        def build(lay):
            self.scan_panel = LayerBPanel(self.db, self.current_user)
            self.scan_panel.set_authorization(self.auth_edit.text())
            self.auth_edit.textChanged.connect(self.scan_panel.set_authorization)
            self.scan_panel.scan_finished.connect(self._on_scan_finished)
            lay.addWidget(self.scan_panel)
        self._tab("主动扫描", build)

    def _build_db_tab(self):
        def build(lay):
            self.db_csv_edit = QLineEdit()
            self.db_csv_edit.setPlaceholderText("凭据 CSV（label,kind,host,port,user,password,database）")
            self.db_csv_edit.setStyleSheet(styles.LINE_EDIT_STYLE)
            btn = QPushButton("选择…")
            btn.clicked.connect(lambda: self._pick_file(self.db_csv_edit,
                                                        "凭据清单 (*.csv)"))
            go = QPushButton("添加")
            go.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
            go.clicked.connect(self._on_load_credentials_csv)
            self._row(lay, "凭据清单:", self.db_csv_edit, btn, go)

            lay.addWidget(QLabel("项目凭据库（口令 AES 加密存储，可多选参与核查）"))
            self.vault_table = QTableWidget(0, 5)
            self.vault_table.setHorizontalHeaderLabels(["ID", "名称", "类型", "地址", "账号"])
            self.vault_table.verticalHeader().setVisible(False)
            self.vault_table.setSelectionBehavior(
                QAbstractItemView.SelectionBehavior.SelectRows)
            self.vault_table.setEditTriggers(
                QAbstractItemView.EditTrigger.NoEditTriggers)
            self.vault_table.horizontalHeader().setSectionResizeMode(
                3, QHeaderView.ResizeMode.Stretch)
            self.vault_table.setMaximumHeight(130)
            lay.addWidget(self.vault_table)
            vrow = QHBoxLayout()
            v_add = QPushButton("添加当前填写项到凭据库")
            v_add.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
            v_add.clicked.connect(self._on_add_vault)
            v_del = QPushButton("删除选中凭据")
            v_del.setStyleSheet(styles.BUTTON_DANGER_STYLE)
            v_del.clicked.connect(self._on_delete_vault)
            v_hint = QLabel("勾选（多选）凭据行即参与核查；未选中时使用手工目标/CSV")
            v_hint.setStyleSheet(
                f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
            vrow.addWidget(v_add)
            vrow.addWidget(v_del)
            vrow.addWidget(v_hint, 1)
            lay.addLayout(vrow)

            self.db_host = QLineEdit(); self.db_host.setPlaceholderText("主机/IP")
            self.db_host.setStyleSheet(styles.LINE_EDIT_STYLE)
            self.db_kind = QComboBox()
            for label, val in (("MySQL", "mysql"), ("PostgreSQL", "pg"), ("Redis", "redis")):
                self.db_kind.addItem(label, val)
            self.db_port = QSpinBox(); self.db_port.setRange(1, 65535); self.db_port.setValue(3306)
            self.db_user = QLineEdit(); self.db_user.setPlaceholderText("账号")
            self.db_user.setStyleSheet(styles.LINE_EDIT_STYLE)
            self.db_pwd = QLineEdit(); self.db_pwd.setPlaceholderText("口令")
            self.db_pwd.setEchoMode(QLineEdit.EchoMode.Password)
            self.db_pwd.setStyleSheet(styles.LINE_EDIT_STYLE)
            self.db_name = QLineEdit(); self.db_name.setPlaceholderText("库名（可选）")
            self.db_name.setStyleSheet(styles.LINE_EDIT_STYLE)
            self.db_tls = QCheckBox("TLS")
            self._row(lay, "目标:", self.db_host, self.db_kind, self.db_port,
                      self.db_user, self.db_pwd, self.db_name, self.db_tls)

            self.db_weak = QCheckBox("弱口令验证（内置字典，单账号连续失败 3 次即停）")
            self.db_max_tables = QSpinBox(); self.db_max_tables.setRange(1, 500)
            self.db_max_tables.setValue(50)
            self.db_max_rows = QSpinBox(); self.db_max_rows.setRange(1, 200)
            self.db_max_rows.setValue(20)
            self.db_concurrency = QSpinBox(); self.db_concurrency.setRange(1, 8)
            self.db_concurrency.setValue(4)
            self._row(lay, self.db_weak, "表上限:", self.db_max_tables,
                      "行上限:", self.db_max_rows, "并发:", self.db_concurrency)
            run = QPushButton("开始数据库核查")
            run.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
            run.clicked.connect(self._on_run_db)
            import_btn = QPushButton("从层次B结果导入目标")
            import_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
            import_btn.clicked.connect(self._on_import_discovery)
            self._row(lay, run, import_btn)
        self._tab("数据库核查", build)

    def _build_api_tab(self):
        def build(lay):
            self.api_single = QLineEdit()
            self.api_single.setPlaceholderText(
                "单个目标 URL（可选，如 https://192.168.1.10）")
            self.api_single.setStyleSheet(styles.LINE_EDIT_STYLE)
            self._row(lay, "目标 URL:", self.api_single)
            self.api_urls_file = QLineEdit()
            self.api_urls_file.setPlaceholderText("URL 清单文件（txt 每行一个 / csv 含 url 列）")
            self.api_urls_file.setStyleSheet(styles.LINE_EDIT_STYLE)
            btn = QPushButton("选择…")
            btn.clicked.connect(lambda: self._pick_file(
                self.api_urls_file, "URL 清单 (*.txt *.csv)"))
            self._row(lay, "URL 清单:", self.api_urls_file, btn)
            self.api_headers = QLineEdit()
            self.api_headers.setPlaceholderText('认证头，如 Cookie: SESSION=xxx  或  Authorization: Bearer xxx')
            self.api_headers.setStyleSheet(styles.LINE_EDIT_STYLE)
            self._row(lay, "认证头:", self.api_headers)
            self.api_level = QComboBox()
            for label, val in (("标准", "standard"), ("深度", "deep"), ("被动", "passive")):
                self.api_level.addItem(label, val)
            self.api_concurrency = QSpinBox(); self.api_concurrency.setRange(1, 10)
            self.api_concurrency.setValue(3)
            self.api_delay = QSpinBox(); self.api_delay.setRange(0, 5); self.api_delay.setValue(1)
            run = QPushButton("开始接口核查")
            run.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
            run.clicked.connect(self._on_run_api)
            self._row(lay, "级别:", self.api_level, "并发:", self.api_concurrency,
                      "间隔(×0.1s):", self.api_delay, run)
        self._tab("接口核查", build)

    def _build_outbound_tab(self):
        def build(lay):
            self.out_log_edit = QLineEdit()
            self.out_log_edit.setPlaceholderText("连接日志（CSV/JSON/JSONL）")
            self.out_log_edit.setStyleSheet(styles.LINE_EDIT_STYLE)
            pick = QPushButton("选择…")
            pick.clicked.connect(lambda: self._pick_file(
                self.out_log_edit, "连接日志 (*.csv *.json *.jsonl)"))
            self._row(lay, "连接日志:", self.out_log_edit, pick)
            self.out_field_map = QComboBox()
            self.out_field_map.addItem("（不套用模板）", "")
            try:
                import outbound_engine
                for name in outbound_engine.load_field_maps():
                    self.out_field_map.addItem(name, name)
            except Exception:
                pass
            self.out_domain_map = QLineEdit()
            self.out_domain_map.setPlaceholderText("域名→IP 映射 CSV（可选，列 domain,ip）")
            self.out_domain_map.setStyleSheet(styles.LINE_EDIT_STYLE)
            pick2 = QPushButton("选择…")
            pick2.clicked.connect(lambda: self._pick_file(
                self.out_domain_map, "域名映射 (*.csv)"))
            run = QPushButton("开始出境分析")
            run.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
            run.clicked.connect(self._on_run_outbound)
            self._row(lay, "字段模板:", self.out_field_map, self.out_domain_map, pick2)
            self._row(lay, run)
        self._tab("出境分析", build)

    def _build_pcap_tab(self):
        def build(lay):
            self.pcap_dir_edit = QLineEdit()
            self.pcap_dir_edit.setPlaceholderText("pcap/pcapng 目录（批量）")
            self.pcap_dir_edit.setStyleSheet(styles.LINE_EDIT_STYLE)
            pick = QPushButton("选择…")
            pick.clicked.connect(self._pick_pcap_dir)
            self._row(lay, "抓包目录:", self.pcap_dir_edit, pick)
            self.pcap_files_label = QLabel("已选文件：0 个")
            self.pcap_files_label.setStyleSheet(
                f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
            lay.addWidget(self.pcap_files_label)
            self.pcap_files = []
            pick_files = QPushButton("选择 pcap 文件（可多选）")
            pick_files.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
            pick_files.clicked.connect(self._pick_pcap_files)
            self.pcap_max = QSpinBox(); self.pcap_max.setRange(1000, 2000000)
            self.pcap_max.setValue(200000); self.pcap_max.setSingleStep(10000)
            run = QPushButton("开始 pcap 分析")
            run.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
            run.clicked.connect(self._on_run_pcap)
            self._row(lay, pick_files, "报文上限:", self.pcap_max, run)
        self._tab("pcap 分析", build)

    def _build_backup_tab(self):
        def build(lay):
            self.backup_dir_edit = QLineEdit()
            self.backup_dir_edit.setPlaceholderText("备份目录（抽样最新 20 个）")
            self.backup_dir_edit.setStyleSheet(styles.LINE_EDIT_STYLE)
            pick = QPushButton("选择…")
            pick.clicked.connect(self._pick_backup_dir)
            self.backup_files_label = QLabel("已选文件：0 个")
            self.backup_files_label.setStyleSheet(
                f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
            self.backup_files = []
            pick_files = QPushButton("选择备份文件（可多选）")
            pick_files.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
            pick_files.clicked.connect(self._pick_backup_files)
            run = QPushButton("开始备份校验")
            run.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
            run.clicked.connect(self._on_run_backup)
            self._row(lay, "备份目录:", self.backup_dir_edit, pick, pick_files, run)
            lay.addWidget(self.backup_files_label)
        self._tab("备份校验", build)

    def _build_runs_tab(self):
        def build(lay):
            row = QHBoxLayout()
            refresh_btn = QPushButton("刷新运行记录")
            refresh_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
            refresh_btn.clicked.connect(self._load_runs)
            row.addWidget(refresh_btn)
            row.addStretch()
            lay.addLayout(row)
            self.runs_table = QTableWidget(0, 8)
            self.runs_table.setHorizontalHeaderLabels(
                ["时间", "工具", "会话", "目标", "发现", "严重/高", "耗时(ms)", "授权"])
            self.runs_table.verticalHeader().setVisible(False)
            self.runs_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            self.runs_table.horizontalHeader().setSectionResizeMode(
                3, QHeaderView.ResizeMode.Stretch)
            lay.addWidget(self.runs_table)
        self._tab("运行记录", build)

    def _build_env_tab(self):
        def build(lay):
            row = QHBoxLayout()
            btn = QPushButton("运行环境自检")
            btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
            btn.clicked.connect(self._on_env_check)
            row.addWidget(btn)
            row.addStretch()
            lay.addLayout(row)
            self.env_view = QTextEdit()
            self.env_view.setReadOnly(True)
            self.env_view.setStyleSheet(styles.TEXT_EDIT_STYLE)
            lay.addWidget(self.env_view)
        self._tab("环境自检", build)

    # ------------------------------------------------------------------
    # 联动
    # ------------------------------------------------------------------
    def set_current_project(self, project_id):
        self.current_project_id = project_id
        try:
            self.scan_panel.set_current_project(project_id)
            self._load_vault()
        except Exception:
            pass
        self._load_runs()

    def set_current_user(self, user):
        self.current_user = user

    def refresh(self):
        self._load_vault()
        self._load_runs()

    # ------------------------------------------------------------------
    # 文件选择
    # ------------------------------------------------------------------
    @staticmethod
    def _pick_file(edit, file_filter):
        path, _ = QFileDialog.getOpenFileName(None, "选择文件", "", file_filter)
        if path:
            edit.setText(path)

    def _pick_pcap_dir(self):
        d = QFileDialog.getExistingDirectory(None, "选择 pcap 目录")
        if d:
            self.pcap_dir_edit.setText(d)

    def _pick_pcap_files(self):
        files, _ = QFileDialog.getOpenFileNames(
            None, "选择抓包文件", "", "pcap/pcapng (*.pcap *.pcapng *.cap);;所有文件 (*)")
        if files:
            self.pcap_files = files
            self.pcap_files_label.setText(f"已选文件：{len(files)} 个")

    def _pick_backup_dir(self):
        d = QFileDialog.getExistingDirectory(None, "选择备份目录")
        if d:
            self.backup_dir_edit.setText(d)

    def _pick_backup_files(self):
        files, _ = QFileDialog.getOpenFileNames(None, "选择备份文件", "", "所有文件 (*)")
        if files:
            self.backup_files = files
            self.backup_files_label.setText(f"已选文件：{len(files)} 个")

    # ---------- 凭据保险箱（P3） ----------
    def _load_vault(self):
        if not hasattr(self, "vault_table"):
            return
        self.vault_table.setRowCount(0)
        if not self.current_project_id:
            return
        try:
            creds = self.db.list_db_credentials(self.current_project_id)
        except Exception:
            return
        for c in creds:
            row = self.vault_table.rowCount()
            self.vault_table.insertRow(row)
            host = c.get("host") or ""
            if c.get("port"):
                host = f"{host}:{c['port']}"
            for col, val in enumerate((str(c["id"]), c.get("label", ""),
                                       c.get("kind", ""), host,
                                       c.get("username") or "-")):
                self.vault_table.setItem(row, col, QTableWidgetItem(val))

    def _on_add_vault(self):
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先在顶部选择项目")
            return
        host = self.db_host.text().strip()
        if not host:
            QMessageBox.warning(self, "提示", "请先填写目标主机")
            return
        try:
            self.db.add_db_credential(
                self.current_project_id,
                self.db_host.text().strip(), self.db_kind.currentData(), host,
                self.db_port.value(), self.db_user.text().strip(),
                CredentialVault.encrypt_password(self.db_pwd.text()),
                self.db_name.text().strip(), self.db_tls.isChecked(), "",
                getattr(self.current_user, "id", None))
        except Exception as e:
            QMessageBox.critical(self, "保存失败", str(e))
            return
        self._load_vault()
        self.status_label.setText("已保存凭据到项目凭据库（口令加密）")

    def _on_delete_vault(self):
        rows = {idx.row() for idx in self.vault_table.selectedIndexes()}
        if not rows or not self.current_project_id:
            return
        item = self.vault_table.item(min(rows), 0)
        if not item:
            return
        self.db.delete_db_credential(int(item.text()), self.current_project_id)
        self._load_vault()

    def _selected_vault_credentials(self):
        if not hasattr(self, "vault_table"):
            return []
        rows = {idx.row() for idx in self.vault_table.selectedIndexes()}
        if not rows:
            return []
        all_creds = {c["id"]: c for c in
                     self.db.list_db_credentials(self.current_project_id)}
        out = []
        for r in sorted(rows):
            item = self.vault_table.item(r, 0)
            if not item:
                continue
            c = all_creds.get(int(item.text()))
            if not c:
                continue
            out.append({
                "label": c.get("label"), "kind": c.get("kind"),
                "host": c.get("host"), "port": c.get("port"),
                "user": c.get("username"),
                "password": CredentialVault.decrypt_password(c.get("password_enc")),
                "database": c.get("db_name") or None,
                "use_tls": bool(c.get("use_tls")),
            })
        return out

    def _on_load_credentials_csv(self):
        path = self.db_csv_edit.text().strip()
        if not path:
            QMessageBox.warning(self, "提示", "请先选择凭据 CSV")
            return
        try:
            import db_probe_engine
            rows = db_probe_engine.credentials_from_csv(path)
        except Exception as e:
            QMessageBox.critical(self, "导入失败", str(e))
            return
        if not rows:
            QMessageBox.warning(self, "提示", "未解析到有效凭据")
            return
        self._credentials = rows
        self.status_label.setText(f"已导入 {len(rows)} 条凭据（将在核查时一并验证）")
        QMessageBox.information(self, "导入完成", f"已加载 {len(rows)} 条凭据")

    # ------------------------------------------------------------------
    # 执行
    # ------------------------------------------------------------------
    def _pick_policy(self):
        path, _ = QFileDialog.getOpenFileName(None, "选择策略文件", "",
                                              "策略 (*.json)")
        if not path:
            return
        self.policy_edit.setText(path)
        try:
            import policy_engine
            policy = policy_engine.load_policy(path)
            # 主动扫描页预填端口与探测级别（可再手工调整）
            if hasattr(self, "scan_panel") and policy.get("ports"):
                self.scan_panel.ports_edit.setText(policy["ports"])
                idx = self.scan_panel.level_combo.findData(
                    policy.get("probe_level", "standard"))
                if idx >= 0:
                    self.scan_panel.level_combo.setCurrentIndex(idx)
            self.status_label.setText(f"已载入策略：{policy.get('name')}")
        except Exception as e:
            QMessageBox.warning(self, "策略无效", str(e))

    def _apply_policy(self, task, tool):
        path = self.policy_edit.text().strip()
        if not path:
            return task
        try:
            import policy_engine
            policy = policy_engine.load_policy(path)
            task = policy_engine.apply_to_task(task, policy, tool)
            if tool == "pcap":
                task["threat_windows"] = policy_engine.threat_config(policy)
                task["threat_disabled"] = policy_engine.disabled_threat_rules(policy)
            self.status_label.setText(f"已套用策略：{policy.get('name')}")
        except Exception as e:
            QMessageBox.warning(self, "策略无效", f"{e}（已按默认参数执行）")
        return task

    def _spec(self):
        project_id = self.current_project_id if self.save_to_project.isChecked() else None
        return {
            "authorization": self.auth_edit.text().strip(),
            "operator": self.operator_edit.text().strip(),
            "project_id": project_id,
        }

    def _start(self, fn, label):
        if self._worker and self._worker.isRunning():
            QMessageBox.information(self, "提示", "已有任务在执行中")
            return
        self.status_label.setText(f"{label}执行中…")
        self.export_btn.setEnabled(False)
        self.report_btn.setEnabled(False)
        self._worker = ToolTaskWorker(fn)
        self._worker.done.connect(self._on_done)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()

    def _on_done(self, result, already_persisted=False):
        self._last_result = result
        lines = tool_runtime.result_to_console_lines(result)
        self.result_view.setPlainText("\n".join(lines))
        self.status_label.setText(
            f"完成：{result.get('summary', {}).get('total', 0)} 条发现，"
            f"耗时 {result.get('duration_ms', 0)}ms")
        self.export_btn.setEnabled(True)
        self.report_btn.setEnabled(True)
        self.evi_btn.setEnabled(True)
        if not already_persisted:
            try:
                tool_runtime.save_tool_run(self.db, result)
            except Exception:
                pass
        self._load_runs()

    def _on_scan_finished(self, raw: dict):
        import time as _t
        started = _t.monotonic() - (raw.get("duration_ms", 0) / 1000.0)
        result = tool_runtime.new_result(
            "layerb-scan",
            targets=[t for t in self.scan_panel.targets_edit.toPlainText().split()
                     if t][:20],
            params={"ports": self.scan_panel.ports_edit.text(),
                    "level": self.scan_panel.level_combo.currentData()},
            authorization=self.auth_edit.text().strip(),
            operator=self.operator_edit.text().strip(),
            project_id=self.current_project_id)
        tool_runtime.add_findings(result, raw.get("findings", []))
        tool_runtime.finalize(result, started)
        result["summary"]["hosts_found"] = raw.get("hosts_found", 0)
        result["summary"]["suppressed"] = raw.get("suppressed", 0)
        result["summary"]["cve_linked"] = raw.get("cve_linked", 0)
        result["summary"]["duration_ms"] = raw.get("duration_ms", result["duration_ms"])
        try:
            tool_runtime.save_tool_run(self.db, result, write_findings=False)
        except Exception:
            pass
        self._on_done(result, already_persisted=True)
        QMessageBox.information(
            self, "扫描完成",
            f"发现 {raw.get('hosts_found', 0)} 台主机，"
            f"finding {len(raw.get('findings', []))} 条已入库为证据草稿（待复核），"
            f"CVE 联动 {raw.get('cve_linked', 0)} 条，"
            f"白名单抑制 {raw.get('suppressed', 0)} 项。")

    def _on_failed(self, msg):
        self.status_label.setText("执行失败")
        QMessageBox.critical(self, "执行失败", msg)

    def _on_run_db(self):
        task = {"credentials": [], "weak": self.db_weak.isChecked(),
                "sensitive": True, "config_checks": True,
                "concurrency": self.db_concurrency.value(),
                "sampling": {"max_tables": self.db_max_tables.value(),
                             "max_rows": self.db_max_rows.value()},
                "credentials_csv": self.db_csv_edit.text().strip()}
        if self.db_host.text().strip():
            task["credentials"].append({
                "label": self.db_host.text().strip(), "kind": self.db_kind.currentData(),
                "host": self.db_host.text().strip(), "port": self.db_port.value(),
                "user": self.db_user.text().strip(), "password": self.db_pwd.text(),
                "database": self.db_name.text().strip() or None,
                "use_tls": self.db_tls.isChecked()})
        vault_cfgs = self._selected_vault_credentials()
        if vault_cfgs:
            task["credentials"].extend(vault_cfgs)
        if not task["credentials"] and not task["credentials_csv"]:
            QMessageBox.warning(self, "提示", "请勾选凭据库、填写目标或选择凭据清单")
            return
        task = self._apply_policy(task, "db-scan")
        spec = self._spec()
        db = self.db if spec.get("project_id") else None
        self._start(lambda: tool_orchestrator._run_db_scan(
            task, spec, db=db), "数据库核查")

    def _on_run_api(self):
        task = {"urls": [self.api_single.text().strip()] if self.api_single.text().strip() else [],
                "urls_file": self.api_urls_file.text().strip(),
                "level": self.api_level.currentData(),
                "concurrency": self.api_concurrency.value(),
                "delay": self.api_delay.value() * 0.1,
                "retries": 1, "headers": {}}
        raw = self.api_headers.text().strip()
        if raw and ":" in raw:
            k, v = raw.split(":", 1)
            task["headers"][k.strip()] = v.strip()
        if not task["urls_file"] and not task["urls"]:
            QMessageBox.warning(self, "提示", "请填写目标 URL 或选择 URL 清单文件")
            return
        task = self._apply_policy(task, "api")
        spec = self._spec()
        db = self.db if spec.get("project_id") else None
        self._start(lambda: tool_orchestrator._run_api(task, spec, db=db),
                    "接口核查")

    def _on_run_outbound(self):
        log = self.out_log_edit.text().strip()
        if not log:
            QMessageBox.warning(self, "提示", "请选择连接日志")
            return
        task = {"log": log, "field_map": self.out_field_map.currentData(),
                "domain_map": self.out_domain_map.text().strip()}
        spec = self._spec()
        self._start(lambda: tool_orchestrator._run_outbound(task, spec), "出境分析")

    def _on_run_pcap(self):
        d = self.pcap_dir_edit.text().strip()
        if not d and not self.pcap_files:
            QMessageBox.warning(self, "提示", "请选择抓包目录或文件")
            return
        task = {"dir": d, "files": list(self.pcap_files),
                "max_packets": self.pcap_max.value()}
        task = self._apply_policy(task, "pcap")
        spec = self._spec()
        self._start(lambda: tool_orchestrator._run_pcap(task, spec), "pcap 分析")

    def _on_run_backup(self):
        d = self.backup_dir_edit.text().strip()
        if not d and not self.backup_files:
            QMessageBox.warning(self, "提示", "请选择备份目录或文件")
            return
        task = {"dir": d, "files": list(self.backup_files), "deep": True}
        spec = self._spec()
        self._start(lambda: tool_orchestrator._run_backup(task, spec), "备份校验")

    # ------------------------------------------------------------------
    # 导出
    # ------------------------------------------------------------------
    def _on_export(self):
        if not self._last_result:
            return
        out_dir = QFileDialog.getExistingDirectory(None, "选择导出目录")
        if not out_dir:
            return
        try:
            paths = tool_runtime.export_all(self._last_result, out_dir)
            QMessageBox.information(self, "导出完成", "\n".join(paths))
        except Exception as e:
            QMessageBox.critical(self, "导出失败", str(e))

    def _on_evi(self):
        """F：把最近一次结果产物打成链式哈希加密取证包。"""
        if not self._last_result:
            return
        pwd, ok = QInputDialog.getText(
            self, "取证包口令", "请输入取证包口令（至少 8 位）：",
            QLineEdit.EchoMode.Password)
        if not ok:
            return
        pwd = (pwd or "").strip()
        if len(pwd) < 8:
            QMessageBox.warning(self, "口令过弱", "口令长度至少 8 位")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "保存取证包", f"{self._last_result.get('tool', 'evidence')}.evi",
            "取证包 (*.evi)")
        if not path:
            return
        try:
            import json as _json
            import tempfile
            import evidence_package
            artifacts = [p for p in (self._last_result.get("artifacts") or [])
                         if os.path.isfile(p)]
            extra = os.path.join(
                tempfile.gettempdir(),
                f"evi_{datetime.now().strftime('%Y%m%d%H%M%S')}.json")
            with open(extra, "w", encoding="utf-8") as fh:
                _json.dump(self._last_result, fh, ensure_ascii=False,
                           indent=2, default=str)
            meta = {"tool": self._last_result.get("tool"),
                    "authorization": self._last_result.get("authorization"),
                    "operator": self._last_result.get("operator"),
                    "project_id": self._last_result.get("project_id")}
            evidence_package.build_evi(artifacts + [extra], path, pwd, meta)
            os.remove(extra)
            info = evidence_package.verify_evi(path, pwd)
            QMessageBox.information(
                self, "取证包已生成",
                f"{path}\n文件 {len(info.get('files', []))} 个，"
                f"链式校验：{'通过' if info.get('ok') else '失败'}")
        except Exception as e:
            QMessageBox.critical(self, "生成失败", str(e))

    def _on_report(self):
        if not self._last_result:
            return
        path, _ = QFileDialog.getSaveFileName(
            None, "保存单工具报告",
            f"{self._last_result.get('tool', 'report')}_"
            f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.docx",
            "Word (*.docx);;PDF (*.pdf)")
        if not path:
            return
        try:
            tool_runtime.build_report(self._last_result, path)
            QMessageBox.information(self, "报告已生成", path)
        except Exception as e:
            QMessageBox.critical(self, "生成失败", str(e))

    # ------------------------------------------------------------------
    # 运行记录 / 环境
    # ------------------------------------------------------------------
    def _load_runs(self):
        if not hasattr(self, "runs_table"):
            return
        self.runs_table.setRowCount(0)
        try:
            rows = self.db.list_tool_runs(self.current_project_id, limit=50)
        except Exception:
            return
        for r in rows:
            sev = r.get("severity_counts") or {}
            targets = r.get("targets") or []
            row = self.runs_table.rowCount()
            self.runs_table.insertRow(row)
            values = [
                (r.get("created_at") or "")[:19],
                r.get("tool") or "",
                "项目" if r.get("session") == "project" else "临时",
                "、".join(str(t) for t in targets[:3])[:80],
                str(r.get("findings_count", 0)),
                f"{sev.get('critical', 0)}/{sev.get('high', 0)}",
                str(r.get("duration_ms", 0)),
                (r.get("authorization") or "—")[:24],
            ]
            for col, text in enumerate(values):
                self.runs_table.setItem(row, col, QTableWidgetItem(text))

    def _on_env_check(self):
        info = tool_runtime.environment_selfcheck()
        lines = []
        for c in info["checks"]:
            lines.append(f"[{'OK' if c['ok'] else 'WARN'}] {c['name']}：{c['detail']}")
        lines.append(f"总体：{'可用' if info['ok'] else '存在缺失项'}")
        self.env_view.setPlainText("\n".join(lines))


    def _on_import_discovery(self):
        """P1-2：读取层次 B 结果，生成凭据清单与 URL 清单并填入本页。"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先在顶部选择项目")
            return
        try:
            import layerb_engine
            findings = [f for f in self.db.get_evidence_findings(self.current_project_id)
                        if str(f.get("source_type", "")).startswith("layerb")]
            cands = layerb_engine.discovery_candidates(findings)
        except Exception as e:
            QMessageBox.critical(self, "导入失败", str(e))
            return
        if not cands["credentials"] and not cands["urls"]:
            QMessageBox.information(self, "提示", "层次 B 结果中未识别到数据库或 Web 目标")
            return
        import csv as _csv
        import tempfile
        tmp_dir = tempfile.mkdtemp()
        if cands["credentials"]:
            path = os.path.join(tmp_dir, "credentials.csv")
            with open(path, "w", encoding="utf-8-sig", newline="") as fh:
                writer = _csv.DictWriter(
                    fh, fieldnames=["label", "kind", "host", "port", "user", "password"])
                writer.writeheader()
                for c in cands["credentials"]:
                    writer.writerow(c)
            self.db_csv_edit.setText(path)
        if cands["urls"]:
            path2 = os.path.join(tmp_dir, "urls.txt")
            with open(path2, "w", encoding="utf-8") as fh:
                fh.write("\n".join(cands["urls"]) + "\n")
            self.api_urls_file.setText(path2)
        self.status_label.setText(
            f"已导入目标：数据库 {len(cands['credentials'])} 个、"
            f"Web/接口 {len(cands['urls'])} 个（凭据需补充账号口令）")
