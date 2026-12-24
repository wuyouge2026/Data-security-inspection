# -*- coding: utf-8 -*-
"""
漏洞库与组件页面（缺失补齐 A3，对齐 Go F3.vue，管理员专用）

功能：
    - NVD 漏洞库：离线导入（CVE API 1.1 / NVD 2.0 JSON）、计数、产品/版本 CPE 查询
    - Web 探测：授权凭证强制 + 轻量安全基线探测，finding 入库为证据草稿
    - 组件与规则包：清单展示 + 规则包完整性校验
"""

import json

from PyQt6.QtCore import QThread, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QFileDialog,
    QTableWidget, QTableWidgetItem, QHeaderView, QAbstractItemView,
    QMessageBox, QLineEdit, QScrollArea
)

import nvd_engine
import outbound_engine
import pcap_engine
from sensitive_scanner import load_sensitive_patterns
from tech_check_engine import load_rule_sets, get_rules_dir
from . import ui_styles as styles


class NVDSyncWorker(QThread):
    """在线同步 NVD（按组件 CPE，需网络；无 Key 约 6.5s/次）。"""
    progress = pyqtSignal(str)
    done = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, db, limit=200, delay=6.5, products=None):
        super().__init__()
        self.db = db
        self.limit = limit
        self.delay = delay
        self.products = products

    def run(self):
        try:
            import nvd_sync
            specs = self.products or nvd_sync.DEFAULT_PRODUCT_SPECS
            stats = nvd_sync.sync_products(
                self.db, specs, limit_per_product=self.limit,
                page_size=200, delay=self.delay,
                progress=lambda m: self.progress.emit(m))
            total_new = sum(x["inserted"] for x in stats)
            self.done.emit({"stats": stats, "inserted": total_new,
                            "total": self.db.count_nvd_cves()})
        except Exception as e:
            self.failed.emit(str(e))


class NVDImportWorker(QThread):
    """NVD 离线导入线程（R3：协作式取消）"""
    import_done = pyqtSignal(int, int, list)  # inserted, total_rows, warnings
    import_error = pyqtSignal(str)

    def __init__(self, db, path, user_id):
        super().__init__()
        self.db = db
        self.path = path
        self.user_id = user_id
        self._cancelled = False

    def request_cancel(self):
        self._cancelled = True

    def run(self):
        try:
            rows, warnings = nvd_engine.import_nvd_file(self.path)
            if self._cancelled:
                return
            inserted = self.db.import_nvd_cves(rows, self.user_id)
            self.import_done.emit(inserted, len(rows), warnings)
        except json.JSONDecodeError as e:
            self.import_error.emit(f"NVD JSON 解析失败：{e}")
        except ValueError as e:
            self.import_error.emit(str(e))
        except Exception as e:
            self.import_error.emit(f"导入失败：{e}")


class ToolTaskWorker(QThread):
    """通用取证工具线程（出境分析 / pcap 分析）"""
    done = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, func):
        super().__init__()
        self.func = func

    def run(self):
        try:
            self.done.emit(self.func())
        except Exception as e:
            self.failed.emit(str(e))



class VulnLibraryWidget(QWidget):
    """漏洞库与组件页面（管理员专用）"""

    def __init__(self, db_manager, current_user, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None
        self._nvd_worker = None
        self._nvd_sync_worker = None
        self._flow_worker = None
        self._init_ui()
        self.refresh()

    def _card(self, title: str):
        card = QWidget()
        card.setStyleSheet(f"background-color: {styles.COLORS['white']}; "
                           "border-radius: 8px; padding: 12px;")
        layout = QVBoxLayout(card)
        h = QLabel(title)
        h.setFont(QFont("Microsoft YaHei", 11, QFont.Weight.Bold))
        h.setStyleSheet(f"color: {styles.COLORS['primary']};")
        layout.addWidget(h)
        return card, layout

    def _init_ui(self):
        # 页面级滚动容器（彻底修复：内容超高等时卡片压缩导致控件重叠）
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(styles.SCROLL_STYLE)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        head = QLabel("漏洞库与组件（F3）")
        head.setFont(QFont("Microsoft YaHei", 15, QFont.Weight.Bold))
        head.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        layout.addWidget(head)

        # ---- NVD 漏洞库 ----
        nvd_card, l1 = self._card("NVD 漏洞库（离线导入，无在线同步）")
        row1 = QHBoxLayout()
        self.nvd_count_label = QLabel("当前漏洞库：0 条 CVE")
        self.nvd_count_label.setStyleSheet(f"font-weight: bold; color: {styles.COLORS['text_primary']};")
        row1.addWidget(self.nvd_count_label)
        row1.addStretch()
        self.nvd_import_btn = QPushButton("选择 NVD JSON 并导入")
        self.nvd_import_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.nvd_import_btn.clicked.connect(self._on_import_nvd)
        row1.addWidget(self.nvd_import_btn)
        self.kev_import_btn = QPushButton("导入 KEV（在野利用标注）")
        self.kev_import_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.kev_import_btn.clicked.connect(self._on_import_kev)
        row1.addWidget(self.kev_import_btn)
        self.cnvd_import_btn = QPushButton("导入 CNVD/CNNVD")
        self.cnvd_import_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.cnvd_import_btn.clicked.connect(self._on_import_cnvd)
        row1.addWidget(self.cnvd_import_btn)
        self.nvd_sync_btn = QPushButton("在线更新（NVD API）")
        self.nvd_sync_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.nvd_sync_btn.clicked.connect(self._on_sync_nvd)
        row1.addWidget(self.nvd_sync_btn)
        l1.addLayout(row1)

        row2 = QHBoxLayout()
        row2.addWidget(QLabel("产品:"))
        self.query_product = QLineEdit()
        self.query_product.setPlaceholderText("如 nginx / mysql / tomcat")
        self.query_product.setStyleSheet(styles.LINE_EDIT_STYLE)
        row2.addWidget(self.query_product, 1)
        row2.addWidget(QLabel("版本:"))
        self.query_version = QLineEdit()
        self.query_version.setPlaceholderText("如 1.24.0（留空=全部版本）")
        self.query_version.setStyleSheet(styles.LINE_EDIT_STYLE)
        row2.addWidget(self.query_version, 1)
        query_btn = QPushButton("CPE 查询")
        query_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        query_btn.clicked.connect(self._on_query_nvd)
        row2.addWidget(query_btn)
        l1.addLayout(row2)

        self.nvd_status = QLabel("")
        self.nvd_status.setStyleSheet(
            f"color: {styles.COLORS['primary']}; font-size: 12px;")
        l1.addWidget(self.nvd_status)

        self.nvd_hits_table = QTableWidget(0, 6)
        self.nvd_hits_table.setHorizontalHeaderLabels(
            ["CVE ID", "CVSS", "发布日期", "在野利用", "CPE 命中数", "描述"])

        exposure_row = QHBoxLayout()
        exposure_btn = QPushButton("资产暴露面反查（台账 IP × 服务 × CVE）")
        exposure_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        exposure_btn.clicked.connect(self._on_asset_exposure)
        exposure_row.addWidget(exposure_btn)
        exposure_row.addStretch()
        l1.addLayout(exposure_row)
        self.nvd_hits_table.verticalHeader().setVisible(False)
        self.nvd_hits_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.nvd_hits_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.nvd_hits_table.setMaximumHeight(160)
        l1.addWidget(self.nvd_hits_table)
        layout.addWidget(nvd_card)

        # ---- 探测能力已并入技术核查 ----
        hint_card, l2 = self._card("Web/接口探测已并入「技术核查 → 接口核查」")
        hint = QLabel("单 URL / 批量 URL、Cookie/Token 认证头、白名单抑制、"
                      "结果导出与单工具报告均在工作台统一提供；"
                      "本页仅保留 CVE 漏洞库、组件与规则包、资产暴露面反查。")
        hint.setWordWrap(True)
        hint.setStyleSheet(
            f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        l2.addWidget(hint)
        layout.addWidget(hint_card)

        # ---- 流量与出境取证（N3 出境分析 / N14 pcap 解析） ----
        flow_card, l4 = self._card("流量与出境取证（连接日志 / pcap 离线分析，结果入证据草稿）")
        row5 = QHBoxLayout()
        self.outbound_btn = QPushButton("导入连接日志并分析出境")
        self.outbound_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.outbound_btn.clicked.connect(self._on_outbound)
        row5.addWidget(self.outbound_btn)
        self.pcap_btn = QPushButton("导入 pcap 并解析明文/泄露")
        self.pcap_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.pcap_btn.clicked.connect(self._on_pcap)
        row5.addWidget(self.pcap_btn)
        row5.addStretch()
        l4.addLayout(row5)
        self.flow_status = QLabel("")
        self.flow_status.setStyleSheet(
            f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        l4.addWidget(self.flow_status)
        self.flow_table = QTableWidget(0, 3)
        self.flow_table.setHorizontalHeaderLabels(["类型", "目标/范围", "说明"])
        self.flow_table.verticalHeader().setVisible(False)
        self.flow_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.flow_table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.Stretch)
        self.flow_table.setMaximumHeight(160)
        l4.addWidget(self.flow_table)
        layout.addWidget(flow_card)

        # ---- 组件与规则包 ----
        comp_card, l3 = self._card("组件与规则包")
        self.comp_table = QTableWidget(0, 4)
        self.comp_table.setHorizontalHeaderLabels(["组件/规则集", "类别", "版本", "说明"])
        self.comp_table.verticalHeader().setVisible(False)
        self.comp_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.comp_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.comp_table.setMaximumHeight(180)
        l3.addWidget(self.comp_table)

        row4 = QHBoxLayout()
        verify_btn = QPushButton("规则包完整性校验")
        verify_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        verify_btn.clicked.connect(self._on_verify_rules)
        row4.addWidget(verify_btn)
        row4.addStretch()
        self.verify_status = QLabel("")
        self.verify_status.setStyleSheet(f"font-size: 12px;")
        row4.addWidget(self.verify_status)
        l3.addLayout(row4)
        layout.addWidget(comp_card)
        layout.addStretch()

        scroll.setWidget(container)
        outer.addWidget(scroll)

    # ---------- 项目/用户联动 ----------

    def set_current_project(self, project_id):
        self.current_project_id = project_id

    def set_current_user(self, user):
        self.current_user = user

    def refresh(self):
        self._refresh_nvd_count()
        self._load_components()

    # ---------- NVD ----------

    def _refresh_nvd_count(self):
        try:
            self.nvd_count_label.setText(f"当前漏洞库：{self.db.count_nvd_cves()} 条 CVE")
        except Exception as e:
            self.nvd_count_label.setText(f"漏洞库读取失败：{e}")

    def _on_sync_nvd(self):
        reply = QMessageBox.question(
            self, "在线更新漏洞库",
            "将通过 NVD API 按常见组件（nginx/Apache/MySQL/PostgreSQL/Redis/"
            "OpenSSL/Log4j/Spring 等）在线同步 CVE，需联网。\n"
            "无 API Key 时约 6.5 秒/次，预计 1–2 分钟；期间可继续使用其他功能。\n是否继续？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        if getattr(self, "_nvd_sync_worker", None) and self._nvd_sync_worker.isRunning():
            QMessageBox.information(self, "提示", "同步进行中，请稍候")
            return
        self.nvd_sync_btn.setEnabled(False)
        self.nvd_status.setText("在线同步中…（限速约 6.5s/次）")
        self._nvd_sync_worker = NVDSyncWorker(self.db)
        self._nvd_sync_worker.progress.connect(self.nvd_status.setText)
        self._nvd_sync_worker.done.connect(self._on_sync_done)
        self._nvd_sync_worker.failed.connect(self._on_sync_failed)
        self._nvd_sync_worker.start()

    def _on_sync_done(self, info: dict):
        self.nvd_sync_btn.setEnabled(True)
        self._refresh_nvd_count()
        self.nvd_status.setText(
            f"在线同步完成：新增 {info['inserted']} 条，库内共 {info['total']} 条")
        lines = [f"{s['label']}：总 {s['total']}，取 {s['fetched']}，新增 {s['inserted']}"
                 + (f"，错误 {s['error']}" if s["error"] else "")
                 for s in info["stats"]]
        QMessageBox.information(self, "漏洞库已更新",
                                f"新增 CVE {info['inserted']} 条，库内共 {info['total']} 条\n"
                                + "\n".join(lines[:10]))

    def _on_sync_failed(self, msg: str):
        self.nvd_sync_btn.setEnabled(True)
        self.nvd_status.setText("")
        QMessageBox.critical(self, "在线同步失败",
                             f"{msg}\n\n可改用“选择 NVD JSON 并导入”离线更新")

    def _on_import_nvd(self):
        if self._nvd_worker and self._nvd_worker.isRunning():
            QMessageBox.information(self, "提示", "正在导入中，请稍候…")
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "选择 NVD JSON（feed / CVE API 1.1 / NVD 2.0）", "",
            "NVD JSON (*.json);;全部文件 (*)")
        if not path:
            return
        user_id = getattr(self.current_user, "id", None)
        self.nvd_status.setText("NVD 导入中…")
        self._nvd_worker = NVDImportWorker(self.db, path, user_id)
        self._nvd_worker.import_done.connect(self._on_nvd_done)
        self._nvd_worker.import_error.connect(self._on_nvd_error)
        self._nvd_worker.start()

    def _on_import_kev(self):
        """深度演进 D16：CISA KEV 离线导入，标注在野利用"""
        path, _ = QFileDialog.getOpenFileName(
            self, "选择 KEV JSON（CISA known exploited vulnerabilities）", "",
            "KEV JSON (*.json);;全部文件 (*)")
        if not path:
            return
        try:
            rows, warnings = nvd_engine.import_kev_file(path)
            marked = self.db.mark_kev(rows)
            self._refresh_nvd_count()
            msg = f"KEV 标注完成：{marked} 条"
            if warnings:
                msg += "\n" + "\n".join(warnings)
            QMessageBox.information(self, "导入完成", msg)
        except Exception as e:
            QMessageBox.critical(self, "导入失败", str(e))

    def _on_import_cnvd(self):
        """深度演进 D17：CNVD/CNNVD 离线导入（JSON/CSV）"""
        path, _ = QFileDialog.getOpenFileName(
            self, "选择 CNVD/CNNVD 离线文件（JSON 或 CSV）", "",
            "CNVD/CNNVD (*.json *.csv);;全部文件 (*)")
        if not path:
            return
        user_id = getattr(self.current_user, "id", None)
        try:
            rows, warnings = nvd_engine.import_cnvd_file(path)
            inserted = self.db.import_nvd_cves(rows, user_id)
            self._refresh_nvd_count()
            msg = f"CNVD/CNNVD 导入完成：新增 {inserted} 条（解析 {len(rows)} 条）"
            if warnings:
                msg += "\n" + "\n".join(warnings)
            QMessageBox.information(self, "导入完成", msg)
        except Exception as e:
            QMessageBox.critical(self, "导入失败", str(e))

    def _on_nvd_done(self, inserted, total_rows, warnings):
        self.nvd_status.setText("")
        self._refresh_nvd_count()
        msg = f"NVD 离线导入完成：新增 {inserted} 条（解析 {total_rows} 条）"
        if warnings:
            msg += "\n" + "\n".join(warnings)
        QMessageBox.information(self, "导入完成", msg)

    def _on_nvd_error(self, msg: str):
        self.nvd_status.setText("")
        QMessageBox.critical(self, "导入失败", msg)

    def _on_query_nvd(self):
        product = self.query_product.text().strip()
        if not product:
            QMessageBox.information(self, "提示", "请输入产品名")
            return
        try:
            # 整改 D15：产品列 SQL 预筛后再精匹配
            rows = self.db.get_all_nvd_cves(product=product.lower())
        except Exception as e:
            QMessageBox.critical(self, "错误", f"查询失败：{e}")
            return
        hits = nvd_engine.query_cpe_match(rows, product, self.query_version.text())
        self.nvd_hits_table.setRowCount(0)
        for h in hits[:100]:
            row = self.nvd_hits_table.rowCount()
            self.nvd_hits_table.insertRow(row)
            try:
                cpe_count = len(json.loads(h.get("cpes") or "[]"))
            except (ValueError, TypeError):
                cpe_count = 0
            desc = (h.get("description") or "")[:120] + ("…" if len(h.get("description") or "") > 120 else "")
            kev_mark = "⚠ 是" if h.get("kev") else "否"
            for col, val in enumerate((h["cve_id"],
                                       str(h.get("cvss_score") or ""),
                                       h.get("published") or "",
                                       kev_mark,
                                       str(cpe_count), desc)):
                self.nvd_hits_table.setItem(row, col, QTableWidgetItem(val))
        if not hits:
            self.nvd_hits_table.setRowCount(1)
            self.nvd_hits_table.setItem(0, 0, QTableWidgetItem("（无命中）"))
        self.nvd_status.setText(f"CPE 匹配命中 {len(hits)} 条" +
                                  ("（含 KEV 在野利用，请优先复核）" if any(h.get("kev") for h in hits) else ""))

    def _on_asset_exposure(self):
        """深度演进 D19：资产暴露面反查（台账 IP × 层次B 服务 × CVE）"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目")
            return
        try:
            report = self.db.get_asset_cve_exposure(self.current_project_id)
        except Exception as e:
            QMessageBox.critical(self, "错误", f"反查失败：{e}")
            return
        if not report:
            QMessageBox.information(
                self, "资产暴露面反查",
                "未发现可关联的资产 IP\n（需先在数据资产台账或层次B核查中产生资产/服务数据）")
            return
        total_cves = sum(r["cve_count"] for r in report)
        lines = []
        for r in report[:15]:
            ports_text = ",".join(str(p) for p in r["ports"]) or "—"
            cves_text = "、".join(r["cves"][:5]) if r["cves"] else "—"
            lines.append(f"{r['ip']}（端口 {ports_text}｜服务 {','.join(r['services']) or '未知'}）"
                         f"：CVE {r['cve_count']} 条 → {cves_text}")
        detail = "\n".join(lines)
        if len(report) > 15:
            detail += f"\n…（其余 {len(report) - 15} 个资产略）"
        QMessageBox.information(self, f"资产暴露面反查：{len(report)} 个资产，关联 CVE {total_cves} 条", detail)

    # ---------- 组件与规则包 ----------

    def _load_components(self):
        self.comp_table.setRowCount(0)
        # 组件中心（引擎 + 规则集 + 规则文件），统一取自 component_registry
        try:
            import component_registry
            rows = (component_registry.list_components()
                    + component_registry.rule_set_rows()
                    + component_registry.rule_file_rows())
        except Exception:
            rows = []
        for item in rows:
            row = self.comp_table.rowCount()
            self.comp_table.insertRow(row)
            for col, val in enumerate((item.get("name", ""),
                                       item.get("category", ""),
                                       item.get("version", ""),
                                       item.get("capability", ""))):
                self.comp_table.setItem(row, col, QTableWidgetItem(str(val)))
        # 规则集清单
        try:
            rule_sets = load_rule_sets()
        except Exception:
            rule_sets = []
        for rs in rule_sets:
            row = self.comp_table.rowCount()
            self.comp_table.insertRow(row)
            for col, val in enumerate((rs.get("name") or "", "规则集",
                                       rs.get("version") or "",
                                       f"{len(rs.get('rules') or [])} 条规则")):
                self.comp_table.setItem(row, col, QTableWidgetItem(val))

    def _on_verify_rules(self):
        rules_dir = get_rules_dir()
        try:
            issues = nvd_engine.verify_rules_pack(rules_dir, load_rule_sets)
        except Exception as e:
            QMessageBox.critical(self, "错误", f"校验失败：{e}")
            return
        if issues:
            self.verify_status.setStyleSheet(f"color: {styles.COLORS['danger']}; font-size: 12px;")
            self.verify_status.setText(f"发现 {len(issues)} 处不一致（见对话框）")
            QMessageBox.warning(self, "规则包完整性校验", "\n".join(issues[:20]))
        else:
            self.verify_status.setStyleSheet(f"color: {styles.COLORS['success']}; font-size: 12px;")
            self.verify_status.setText("规则包完整性校验通过")
            QMessageBox.information(self, "规则包完整性校验", "校验通过，未发现不一致")


    # ---------- N3 出境分析 / N14 pcap 解析 ----------

    def _flow_add_row(self, kind, target, desc):
        row = self.flow_table.rowCount()
        self.flow_table.insertRow(row)
        for col, val in enumerate((kind, str(target)[:80], str(desc)[:120])):
            self.flow_table.setItem(row, col, QTableWidgetItem(val))

    def _save_tool_findings(self, findings, source_type):
        saved = 0
        for f in findings:
            try:
                self.db.save_evidence_finding(
                    None, self.current_project_id, source_type,
                    f.get("category", ""), f.get("rule_id", ""),
                    f.get("item_code", ""), f.get("verdict", "partial"),
                    f.get("severity", "medium"), f.get("title", ""),
                    f.get("evidence_summary", ""),
                    "、".join(f.get("samples") or [])[:800],
                    f.get("target_text", ""))
                saved += 1
            except Exception:
                continue
        return saved

    def _on_outbound(self):
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先在基础信息配置中选择项目")
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "选择连接日志", "", "连接日志 (*.csv *.json *.jsonl);;所有文件 (*)")
        if not path:
            return
        self.flow_status.setText("出境分析中…")
        self.outbound_btn.setEnabled(False)

        def _task():
            rows = outbound_engine.load_connections(path)
            result = outbound_engine.analyze_outbound(rows)
            findings = outbound_engine.outbound_to_findings(result)
            saved = self._save_tool_findings(findings, "outbound")
            return {"result": result, "saved": saved}

        self._flow_worker = ToolTaskWorker(_task)
        self._flow_worker.done.connect(self._on_outbound_done)
        self._flow_worker.failed.connect(self._on_flow_failed)
        self._flow_worker.start()

    def _on_outbound_done(self, data):
        self.outbound_btn.setEnabled(True)
        result = data["result"]
        self.flow_status.setText(
            f"{result['summary']}；已生成证据草稿 {data['saved']} 条")
        self.flow_table.setRowCount(0)
        for row in result.get("by_region", []):
            self._flow_add_row(f"出境-{row['region']}",
                               f"{row['connections']} 条连接", row.get("apps", ""))
        for row in result.get("outbound", [])[:10]:
            self._flow_add_row("连接", f"{row['src_ip']} -> {row['dst_ip']}:{row['port']}",
                               f"{row.get('region')} {row.get('app') or ''}")

    def _on_pcap(self):
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先在基础信息配置中选择项目")
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "选择抓包文件", "", "pcap (*.pcap *.cap);;所有文件 (*)")
        if not path:
            return
        self.flow_status.setText("pcap 解析中…")
        self.pcap_btn.setEnabled(False)

        def _task():
            patterns = load_sensitive_patterns()
            result = pcap_engine.analyze_pcap(path, patterns=patterns)
            saved = self._save_tool_findings(result.get("findings", []), "pcap_flow")
            return {"result": result, "saved": saved}

        self._flow_worker = ToolTaskWorker(_task)
        self._flow_worker.done.connect(self._on_pcap_done)
        self._flow_worker.failed.connect(self._on_flow_failed)
        self._flow_worker.start()

    def _on_pcap_done(self, data):
        self.pcap_btn.setEnabled(True)
        result = data["result"]
        self.flow_status.setText(
            f"{result['summary']}；已生成证据草稿 {data['saved']} 条")
        self.flow_table.setRowCount(0)
        for row in result.get("plaintext_protocols", []):
            self._flow_add_row("明文协议", row["name"], f"{row['packets']} 个报文")
        for row in result.get("top_talkers", [])[:6]:
            self._flow_add_row("主机", row["ip"], f"{row['packets']} 个报文")

    def _on_flow_failed(self, msg):
        self.outbound_btn.setEnabled(True)
        self.pcap_btn.setEnabled(True)
        self.flow_status.setText("")
        QMessageBox.critical(self, "分析失败", msg)
