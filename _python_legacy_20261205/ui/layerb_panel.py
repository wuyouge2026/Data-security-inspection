# -*- coding: utf-8 -*-
"""层次 B 主动扫描面板（从 layerb_widget 抽取，供技术核查工作台嵌入）。

拆分目的（合并评估 P1）：扫描配置/结果/白名单/引擎清单成为一个可复用面板，
授权凭证与操作人由外层页面（技术核查工作台）统一提供，扫描结果通过
scan_finished 信号交给外层记录 tool_runs。
"""

from PyQt6.QtCore import QThread, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QAbstractItemView, QMessageBox, QComboBox,
    QLineEdit, QTextEdit, QSpinBox, QFrame, QScrollArea, QCheckBox, QFileDialog
)

import layerb_engine
from . import ui_styles as styles


class LayerBScanWorker(QThread):
    """层次 B 扫描线程（R3：协作式取消，不使用 terminate）"""
    progress = pyqtSignal(int, int)
    scan_done = pyqtSignal(dict)
    scan_error = pyqtSignal(str)

    def __init__(self, db, project_id, targets_text, ports_text,
                 authorization_ref, user_id, probe_level="standard"):
        super().__init__()
        self.db = db
        self.project_id = project_id
        self.targets_text = targets_text
        self.ports_text = ports_text
        self.authorization_ref = authorization_ref
        self.user_id = user_id
        self.probe_level = probe_level
        self._cancelled = False

    def request_cancel(self):
        self._cancelled = True

    def run(self):
        started_task_id = None
        try:
            targets = layerb_engine.parse_targets(self.targets_text)
            ports = layerb_engine.parse_ports(self.ports_text)
            whitelist = self.db.list_layerb_whitelist(self.project_id)

            task_id = self.db.save_layerb_task(
                self.project_id, self.targets_text.strip(),
                ",".join(str(p) for p in ports),
                "tcp-probe", self.authorization_ref, self.user_id)
            started_task_id = task_id

            def on_cancel():
                return self._cancelled

            def on_progress(done, total):
                self.progress.emit(done, total)

            result = layerb_engine.scan(targets, ports, whitelist,
                                        cancel_check=on_cancel,
                                        progress_cb=on_progress,
                                        probe_level=self.probe_level)
            if self._cancelled:
                self.db.finish_layerb_task(task_id, "cancelled", len(result["hosts"]),
                                           0, result["suppressed_host"] + result["suppressed_port"],
                                           result["duration_ms"])
                self.scan_error.emit("扫描已取消（已完成部分未入库）")
                return

            # findings 草稿入库（source_type=layerb_scan；待“证据导入”页人工复核）
            for fnd in result["findings"]:
                host_ip = fnd.pop("host_ip", "")
                self.db.save_evidence_finding(
                    import_id=None,
                    project_id=self.project_id,
                    source_type="layerb_scan",
                    category=fnd["category"],
                    rule_id=fnd["rule_id"],
                    item_code=fnd["item_code"],
                    verdict=fnd["verdict"],
                    severity=fnd["severity"],
                    title=fnd["title"],
                    evidence_summary=fnd["evidence_summary"],
                    samples=fnd.get("samples", ""),
                    target_text=fnd.get("target_text", ""),
                )
            self.db.bump_layerb_whitelist_hits(result["whitelist_rule_ids"])

            # 深度演进 D6/D13：服务版本 → NVD CVE 联动（finding 草稿，待复核）
            cve_linked = 0
            try:
                nvd_rows = self.db.get_all_nvd_cves()
                if nvd_rows:
                    from nvd_engine import query_cpe_match
                    for product, version, ip, port in result["service_versions"][:20]:
                        for hit in query_cpe_match(nvd_rows, product, version)[:5]:
                            self.db.save_evidence_finding(
                                import_id=None,
                                project_id=self.project_id,
                                source_type="layerb_scan",
                                category="vulnerability",
                                rule_id=hit["cve_id"],
                                item_code="",
                                verdict="partial",
                                severity="high" if (hit.get("cvss_score") or 0) >= 7 else "medium",
                                title=f"{ip}:{port} {product} {version} 关联 {hit['cve_id']}",
                                evidence_summary=(hit.get("description") or "")[:200],
                                target_text=f"{ip}:{port}")
                            cve_linked += 1
            except Exception:
                pass  # CVE 联动降级不影响扫描主流程
            result["cve_linked"] = cve_linked
            self.db.finish_layerb_task(
                task_id, "completed", len(result["hosts"]),
                len(result["findings"]), result["suppressed_host"] + result["suppressed_port"],
                result["duration_ms"])

            result["task_id"] = task_id
            result["hosts_found"] = len(result["hosts"])
            result["suppressed"] = result["suppressed_host"] + result["suppressed_port"]
            self.scan_done.emit(result)
        except layerb_engine.ScanAborted:
            if started_task_id is not None:
                self.db.finish_layerb_task(started_task_id, "cancelled", 0, 0, 0, 0)
            self.scan_error.emit("扫描已取消")
        except ValueError as e:
            if started_task_id is not None:
                self.db.finish_layerb_task(started_task_id, "failed", 0, 0, 0, 0)
            self.scan_error.emit(str(e))
        except Exception as e:
            if started_task_id is not None:
                self.db.finish_layerb_task(started_task_id, "failed", 0, 0, 0, 0)
            self.scan_error.emit(f"扫描失败：{e}")


class LayerBPanel(QWidget):
    """主动扫描面板：配置 + 结果 + 白名单 + 引擎能力。"""

    scan_finished = pyqtSignal(dict)
    scan_failed = pyqtSignal(str)

    def __init__(self, db_manager, current_user=None, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None
        self._worker = None
        self._authorization = ""
        self._build_ui()
        self.refresh()

    # ---------- UI ----------
    def _card(self):
        card = QWidget()
        card.setStyleSheet(f"background-color: {styles.COLORS['white']}; "
                           "border-radius: 8px; padding: 12px;")
        return card, QVBoxLayout(card)

    def _build_ui(self):
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(styles.SCROLL_STYLE)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 4, 0, 4)
        layout.setSpacing(12)

        warn = QLabel("⚠ 主动扫描属于侵入性探测，必须在书面授权范围内执行；"
                      "授权凭证将随任务入库并与 findings 关联，可审计。"
                      "扫描须先选择项目（结果落库为证据草稿）。")
        warn.setWordWrap(True)
        warn.setStyleSheet(f"color: {styles.COLORS['warning']}; font-weight: bold; "
                           f"background-color: {styles.COLORS['warning_light']}; "
                           "border: 1px solid #FDE68A; border-radius: 6px; padding: 10px;")
        layout.addWidget(warn)

        self.session_hint = QLabel("")
        self.session_hint.setStyleSheet(
            f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        layout.addWidget(self.session_hint)

        # 扫描配置
        card, l1 = self._card()
        l1.addWidget(QLabel("扫描目标（单 IP / IPv4 CIDR，逗号或空格分隔）"))
        self.targets_edit = QTextEdit()
        self.targets_edit.setPlaceholderText("如：192.168.1.0/24, 10.0.0.5")
        self.targets_edit.setMaximumHeight(60)
        self.targets_edit.setStyleSheet(styles.TEXT_EDIT_STYLE)
        l1.addWidget(self.targets_edit)

        row = QHBoxLayout()
        row.addWidget(QLabel("端口清单:"))
        self.ports_edit = QLineEdit(", ".join(str(p) for p in layerb_engine.DEFAULT_PORTS))
        self.ports_edit.setStyleSheet(styles.LINE_EDIT_STYLE)
        row.addWidget(self.ports_edit, 1)
        row.addWidget(QLabel("超时(秒):"))
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(1, 10)
        self.timeout_spin.setValue(1)
        row.addWidget(self.timeout_spin)
        row.addWidget(QLabel("探测级别:"))
        self.level_combo = QComboBox()
        self.level_combo.addItem("标准（握手/PING/证书）", "standard")
        self.level_combo.addItem("深度（标准 + 扩展探测项）", "deep")
        self.level_combo.addItem("被动（仅读，不发送报文）", "passive")
        row.addWidget(self.level_combo)
        l1.addLayout(row)

        btn_row = QHBoxLayout()
        self.start_btn = QPushButton("开始扫描")
        self.start_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.start_btn.clicked.connect(self._on_start)
        btn_row.addWidget(self.start_btn)
        self.cancel_btn = QPushButton("取消")
        self.cancel_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._on_cancel)
        btn_row.addWidget(self.cancel_btn)
        btn_row.addStretch()
        self.progress_label = QLabel("")
        self.progress_label.setStyleSheet(
            f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        btn_row.addWidget(self.progress_label)
        l1.addLayout(btn_row)
        layout.addWidget(card)

        # 结果摘要
        result_card, l2 = self._card()
        l2.addWidget(QLabel("扫描结果摘要（findings 已入库为证据草稿，请到“证据导入”页逐条复核）"))
        stats_row = QHBoxLayout()
        self.stat_labels = {}
        for key, label in (("hosts_found", "发现主机"), ("findings_count", "findings"),
                           ("suppressed", "白名单抑制"), ("duration_ms", "耗时(ms)")):
            frame = QFrame()
            frame.setStyleSheet(f"background-color: {styles.COLORS['subtle']}; "
                                "border-radius: 6px; padding: 8px;")
            fl = QVBoxLayout(frame)
            k = QLabel(label)
            k.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 11px;")
            v = QLabel("—")
            v.setFont(QFont("Microsoft YaHei", 13, QFont.Weight.Bold))
            v.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
            fl.addWidget(k)
            fl.addWidget(v)
            self.stat_labels[key] = v
            stats_row.addWidget(frame)
        l2.addLayout(stats_row)
        layout.addWidget(result_card)

        # 白名单
        wl_card, l3 = self._card()
        l3.addWidget(QLabel("白名单管理（误报抑制，命中自动计数；url/regex 同时作用于接口探测）"))
        self.wl_table = QTableWidget(0, 5)
        self.wl_table.setHorizontalHeaderLabels(
            ["ID", "类型", "规则", "有效期", "命中次数"])
        self.wl_table.verticalHeader().setVisible(False)
        self.wl_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.wl_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.wl_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        l3.addWidget(self.wl_table)

        add_row = QHBoxLayout()
        self.wl_type = QComboBox()
        self.wl_type.addItem("IP", "ip")
        self.wl_type.addItem("CIDR", "cidr")
        self.wl_type.addItem("端口", "port")
        self.wl_type.addItem("URL 前缀（抑制 web 探测）", "url")
        self.wl_type.addItem("正则（抑制标题/目标文本）", "regex")
        self.wl_pattern = QLineEdit()
        self.wl_pattern.setPlaceholderText("如 192.168.1.10 / 10.0.0.0/8 / 3389 / https://gw.example.com")
        self.wl_pattern.setStyleSheet(styles.LINE_EDIT_STYLE)
        self.wl_note = QLineEdit()
        self.wl_note.setPlaceholderText("备注（可选）")
        self.wl_note.setStyleSheet(styles.LINE_EDIT_STYLE)
        add_row.addWidget(QLabel("类型:"))
        add_row.addWidget(self.wl_type)
        add_row.addWidget(QLabel("规则:"))
        add_row.addWidget(self.wl_pattern, 1)
        add_row.addWidget(QLabel("备注:"))
        add_row.addWidget(self.wl_note, 1)
        wl_add_btn = QPushButton("添加")
        wl_add_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        wl_add_btn.clicked.connect(self._on_add_whitelist)
        add_row.addWidget(wl_add_btn)
        wl_del_btn = QPushButton("删除选中")
        wl_del_btn.setStyleSheet(styles.BUTTON_DANGER_STYLE)
        wl_del_btn.clicked.connect(self._on_delete_whitelist)
        add_row.addWidget(wl_del_btn)
        l3.addLayout(add_row)

        val_row = QHBoxLayout()
        self.wl_from = QLineEdit()
        self.wl_from.setPlaceholderText("生效日期 YYYY-MM-DD（空=立即）")
        self.wl_from.setStyleSheet(styles.LINE_EDIT_STYLE)
        self.wl_to = QLineEdit()
        self.wl_to.setPlaceholderText("失效日期 YYYY-MM-DD（空=长期）")
        self.wl_to.setStyleSheet(styles.LINE_EDIT_STYLE)
        self.wl_enabled = QCheckBox("启用")
        self.wl_enabled.setChecked(True)
        wl_export = QPushButton("导出 JSON")
        wl_export.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        wl_export.clicked.connect(self._on_export_whitelist)
        wl_import = QPushButton("导入 JSON")
        wl_export.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        wl_import.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        wl_import.clicked.connect(self._on_import_whitelist)
        val_row.addWidget(QLabel("有效期:"))
        val_row.addWidget(self.wl_from, 1)
        val_row.addWidget(self.wl_to, 1)
        val_row.addWidget(self.wl_enabled)
        val_row.addWidget(wl_export)
        val_row.addWidget(wl_import)
        l3.addLayout(val_row)
        layout.addWidget(wl_card)

        # 引擎能力
        spec_card, l4 = self._card()
        l4.addWidget(QLabel("引擎能力清单（主动扫描）"))
        self.spec_table = QTableWidget(0, 4)
        self.spec_table.setHorizontalHeaderLabels(["引擎", "版本", "能力", "需授权"])
        self.spec_table.verticalHeader().setVisible(False)
        self.spec_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.spec_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        for spec in layerb_engine.LAYERB_ENGINE_SPECS:
            row_i = self.spec_table.rowCount()
            self.spec_table.insertRow(row_i)
            for col, val in enumerate((spec["name"], spec["version"],
                                       spec["capability"],
                                       "是" if spec["requires_auth"] else "否")):
                self.spec_table.setItem(row_i, col, QTableWidgetItem(val))
        l4.addWidget(self.spec_table)
        layout.addWidget(spec_card)
        layout.addStretch()

        scroll.setWidget(container)
        outer.addWidget(scroll)

    # ---------- 外部接口 ----------
    def set_current_project(self, project_id):
        self.current_project_id = project_id
        self.refresh()

    def set_current_user(self, user):
        self.current_user = user

    def set_authorization(self, text: str):
        self._authorization = (text or "").strip()

    def refresh(self):
        has_project = bool(self.current_project_id)
        self.start_btn.setEnabled(has_project)
        self.session_hint.setText(
            "" if has_project else "未选择项目：主动扫描需在顶部选择项目后才能执行")
        self._load_whitelist()
        self._load_last_task()

    # ---------- 扫描 ----------
    def _on_start(self):
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先在顶部选择项目")
            return
        if not self._authorization:
            QMessageBox.warning(self, "提示", "必须填写授权凭证后才能开始扫描")
            return
        if self._worker and self._worker.isRunning():
            QMessageBox.information(self, "提示", "扫描进行中，请等待完成或先取消")
            return
        user_id = getattr(self.current_user, "id", None)
        self.start_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.progress_label.setText("扫描中…")
        self._worker = LayerBScanWorker(
            self.db, self.current_project_id,
            self.targets_edit.toPlainText(), self.ports_edit.text(),
            self._authorization, user_id, probe_level=self.level_combo.currentData())
        self._worker.progress.connect(
            lambda done, total: self.progress_label.setText(f"扫描中… {done}/{total}"))
        self._worker.scan_done.connect(self._on_scan_done)
        self._worker.scan_error.connect(self._on_scan_error)
        self._worker.start()

    def _on_cancel(self):
        if self._worker:
            self._worker.request_cancel()
        self.progress_label.setText("正在取消…")

    def _on_scan_done(self, result: dict):
        self._reset_buttons()
        for key, value in (("hosts_found", result.get("hosts_found", 0)),
                           ("findings_count", result.get("findings_count",
                                                         len(result.get("findings", [])))),
                           ("suppressed", result.get("suppressed", 0)),
                           ("duration_ms", result.get("duration_ms", 0))):
            self.stat_labels[key].setText(str(value))
        self.progress_label.setText(f"扫描完成（任务 #{result.get('task_id')}）")
        self.scan_finished.emit(result)

    def _on_scan_error(self, msg: str):
        self._reset_buttons()
        self.progress_label.setText("")
        if "已取消" in msg:
            QMessageBox.information(self, "已取消", msg)
        else:
            QMessageBox.critical(self, "扫描失败", msg)
        self.scan_failed.emit(msg)

    def _reset_buttons(self):
        self.start_btn.setEnabled(bool(self.current_project_id))
        self.cancel_btn.setEnabled(False)

    # ---------- 白名单 ----------
    def _load_whitelist(self):
        self.wl_table.setRowCount(0)
        if not self.current_project_id:
            return
        try:
            rules = self.db.list_layerb_whitelist(self.current_project_id)
        except Exception as e:
            QMessageBox.critical(self, "错误", f"加载白名单失败：{e}")
            return
        for r in rules:
            row_i = self.wl_table.rowCount()
            self.wl_table.insertRow(row_i)
            validity = "—"
            if r.get("effective_from") or r.get("effective_to"):
                validity = (f"{r.get('effective_from') or '始'} ~ "
                            f"{r.get('effective_to') or '今'}")
            if not int(r.get("enabled", 1) or 0):
                validity = "已停用"
            for col, val in enumerate((str(r["id"]), r["rule_type"], r["pattern"],
                                       validity, str(r.get("hit_count", 0)))):
                self.wl_table.setItem(row_i, col, QTableWidgetItem(val))

    def _on_add_whitelist(self):
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目")
            return
        pattern = self.wl_pattern.text().strip()
        if not pattern:
            QMessageBox.warning(self, "提示", "规则内容为空")
            return
        try:
            self.db.add_layerb_whitelist(
                self.current_project_id, self.wl_type.currentData(), pattern,
                self.wl_note.text().strip(),
                self.wl_from.text().strip() or None,
                self.wl_to.text().strip() or None,
                self.wl_enabled.isChecked())
        except ValueError as e:
            QMessageBox.warning(self, "无法添加", str(e))
            return
        except Exception as e:
            QMessageBox.critical(self, "错误", f"添加失败：{e}")
            return
        self.wl_pattern.clear()
        self.wl_note.clear()
        self._load_whitelist()

    def _on_delete_whitelist(self):
        rows = {idx.row() for idx in self.wl_table.selectedIndexes()}
        if not rows:
            return
        item = self.wl_table.item(min(rows), 0)
        if not item:
            return
        self.db.delete_layerb_whitelist(int(item.text()), self.current_project_id)
        self._load_whitelist()

    # ---------- 白名单导入导出（C） ----------
    def _on_export_whitelist(self):
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目")
            return
        path, _ = QFileDialog.getSaveFileName(
            None, "导出白名单", "whitelist.json", "JSON (*.json)")
        if not path:
            return
        try:
            import json as _json
            data = self.db.export_layerb_whitelist(self.current_project_id)
            with open(path, "w", encoding="utf-8") as fh:
                _json.dump(data, fh, ensure_ascii=False, indent=2)
            QMessageBox.information(self, "导出完成", f"{len(data)} 条规则 → {path}")
        except Exception as e:
            QMessageBox.critical(self, "导出失败", str(e))

    def _on_import_whitelist(self):
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目")
            return
        path, _ = QFileDialog.getOpenFileName(
            None, "导入白名单", "", "JSON (*.json)")
        if not path:
            return
        try:
            import json as _json
            with open(path, encoding="utf-8") as fh:
                items = _json.load(fh)
            if isinstance(items, dict):
                items = items.get("rules") or items.get("items") or []
            result = self.db.import_layerb_whitelist(self.current_project_id, items)
            self._load_whitelist()
            QMessageBox.information(
                self, "导入完成",
                f"成功 {result['imported']} 条，跳过 {result['skipped']} 条（非法/重复）")
        except Exception as e:
            QMessageBox.critical(self, "导入失败", str(e))

    def _load_last_task(self):
        if not self.current_project_id:
            return
        try:
            task = self.db.get_last_layerb_task(self.current_project_id)
        except Exception:
            task = None
        if task and task.get("status") == "completed":
            for key, value in (("hosts_found", task.get("hosts_found", 0)),
                               ("findings_count", task.get("findings_count", 0)),
                               ("suppressed", task.get("suppressed_count", 0)),
                               ("duration_ms", task.get("duration_ms", 0))):
                self.stat_labels[key].setText(str(value))
