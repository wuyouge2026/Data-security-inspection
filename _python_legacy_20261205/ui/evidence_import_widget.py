# -*- coding: utf-8 -*-
"""
证据导入与复核工作流（缺失补齐 A2，对齐 Go EvidenceImport.vue / F1）

功能：
    - 导入工具箱检测证据 JSON（schema_version 1.x，与 Go 交换格式兼容）
    - 原始 JSON AES 加密留存（EvidenceFileUtil V2）
    - 导入批次表（findings/待复核/已确认/已驳回/资产 计数）
    - finding 逐条人工复核：confirmed 且 fail/partial/error 自动生成风险识别记录
    - 一键"填充资产台账"（写入 data_asset_structured）
"""

import json
import os

from PyQt6.QtCore import QThread, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QFileDialog,
    QTableWidget, QTableWidgetItem, QHeaderView, QAbstractItemView,
    QMessageBox, QComboBox, QScrollArea
)

from utils import EvidenceFileUtil
from . import ui_styles as styles

SUPPORTED_SCHEMA_MAJOR = "1"


class EvidenceImportWorker(QThread):
    """后台导入线程：解析 JSON → 加密留存 → finding 草稿入库（整改 R3：可协作取消）"""
    import_done = pyqtSignal(dict)
    import_error = pyqtSignal(str)

    def __init__(self, db, project_id, json_path, user_id):
        super().__init__()
        self.db = db
        self.project_id = project_id
        self.json_path = json_path
        self.user_id = user_id
        self._cancelled = False

    def request_cancel(self):
        self._cancelled = True

    def run(self):
        try:
            if self._cancelled:
                return
            with open(self.json_path, "r", encoding="utf-8", errors="replace") as f:
                bundle = json.load(f)
            if self._cancelled:
                return

            schema_version = str(bundle.get("schema_version") or "")
            if not schema_version or not schema_version.startswith(SUPPORTED_SCHEMA_MAJOR + "."):
                self.import_error.emit(
                    f"schema_version {schema_version!r} 不受支持（当前兼容 {SUPPORTED_SCHEMA_MAJOR}.x）")
                return

            producer = bundle.get("producer") or {}
            assets = bundle.get("assets") or []
            findings = bundle.get("findings") or []

            import_id = self.db.save_evidence_import(
                project_id=self.project_id,
                source_file=os.path.basename(self.json_path),
                schema_version=schema_version,
                producer_product=str(producer.get("product") or ""),
                producer_version=str(producer.get("version") or ""),
                generated_at=str(bundle.get("generated_at") or ""),
                raw_path="", assets_json=json.dumps(assets, ensure_ascii=False),
                user_id=self.user_id,
            )

            # 原始 JSON 加密留存（R2a V2 通道）
            ev_dir = os.path.join(os.path.dirname(self.db.db_path), "evidence")
            target_path, _h, _w = EvidenceFileUtil.encrypt_to_evidence_dir(
                ev_dir, import_id, self.json_path, "bundle.json")
            self.db.set_import_raw_path(import_id, target_path)

            if self._cancelled:
                return

            # finding 草稿入库（不自动定级）
            skipped = 0
            for fnd in findings:
                if self._cancelled:
                    return
                verdict = str(fnd.get("verdict") or "")
                if verdict not in ("pass", "partial", "fail", "not_found", "error"):
                    skipped += 1
                    continue
                target = fnd.get("target") or {}
                target_text = " ".join(
                    f"{k}={v}" for k, v in target.items() if v not in (None, ""))
                self.db.save_evidence_finding(
                    import_id=import_id,
                    project_id=self.project_id,
                    source_type="toolbox",
                    category=str(fnd.get("category") or ""),
                    rule_id=str(fnd.get("rule_id") or ""),
                    item_code=str(fnd.get("item_code") or ""),
                    verdict=verdict,
                    severity=str(fnd.get("severity_hint") or ""),
                    title=str(fnd.get("finding_id") or fnd.get("rule_id") or "证据 finding"),
                    evidence_summary=str(fnd.get("evidence_summary") or ""),
                    samples=json.dumps(fnd.get("samples") or [], ensure_ascii=False),
                    target_text=target_text,
                    asset_payload="",
                )

            self.db.set_import_counts(import_id, len(findings), len(assets), skipped)
            self.import_done.emit({
                "import_id": import_id,
                "findings": len(findings),
                "assets": len(assets),
                "skipped": skipped,
                "raw_file": target_path,
            })
        except json.JSONDecodeError as e:
            self.import_error.emit(f"证据 JSON 解析失败：{e}")
        except Exception as e:
            self.import_error.emit(str(e))


class EvidenceImportWidget(QWidget):
    """证据导入页面"""

    def __init__(self, db_manager, current_user, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None
        self._worker = None
        self._current_import_id = None
        self._init_ui()
        self.refresh()

    def _card(self):
        card = QWidget()
        card.setStyleSheet(f"background-color: {styles.COLORS['white']}; "
                           "border-radius: 8px; padding: 12px;")
        return card, QVBoxLayout(card)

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

        head = QLabel("证据导入")
        head.setFont(QFont("Microsoft YaHei", 15, QFont.Weight.Bold))
        head.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
        layout.addWidget(head)

        # 导入区
        card, l1 = self._card()
        tip = QLabel("导入工具箱检测证据（JSON 交换格式，schema_version 1.x）。"
                     "finding 仅作为风险识别草稿，须逐条人工复核后方可进入评估结论；"
                     "原始 JSON 以 AES-256 加密留存。")
        tip.setWordWrap(True)
        tip.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        l1.addWidget(tip)

        row = QHBoxLayout()
        self.import_btn = QPushButton("选择证据 JSON 并导入")
        self.import_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.import_btn.clicked.connect(self._on_import_clicked)
        row.addWidget(self.import_btn)
        row.addStretch()
        self.import_status = QLabel("")
        self.import_status.setStyleSheet(f"color: {styles.COLORS['primary']}; font-size: 12px;")
        row.addWidget(self.import_status)
        l1.addLayout(row)
        layout.addWidget(card)

        # 批次表
        card2, l2 = self._card()
        l2.addWidget(QLabel("导入批次"))
        self.batch_table = QTableWidget(0, 9)
        self.batch_table.setHorizontalHeaderLabels(
            ["批次", "来源文件", "Schema", "产品", "findings", "待复核", "已确认", "已驳回", "资产"])
        self.batch_table.verticalHeader().setVisible(False)
        self.batch_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.batch_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.batch_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.batch_table.clicked.connect(self._on_batch_clicked)
        l2.addWidget(self.batch_table)

        row2 = QHBoxLayout()
        self.fill_assets_btn = QPushButton("填充资产台账（选中批次）")
        self.fill_assets_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.fill_assets_btn.clicked.connect(self._on_fill_assets)
        row2.addWidget(self.fill_assets_btn)
        row2.addStretch()
        l2.addLayout(row2)
        layout.addWidget(card2)

        # findings 复核区
        card3, l3 = self._card()
        head_row = QHBoxLayout()
        head_row.addWidget(QLabel("检测发现（finding）复核"))
        head_row.addStretch()
        head_row.addWidget(QLabel("状态过滤:"))
        self.status_combo = QComboBox()
        self.status_combo.addItem("全部", "")
        self.status_combo.addItem("待复核", "pending")
        self.status_combo.addItem("已确认", "confirmed")
        self.status_combo.addItem("已驳回", "rejected")
        self.status_combo.currentIndexChanged.connect(lambda _i: self._load_findings())
        head_row.addWidget(self.status_combo)
        head_row.addWidget(QLabel("严重度:"))
        self.severity_combo = QComboBox()
        for label, val in (("全部", ""), ("严重", "critical"), ("高", "high"),
                           ("中", "medium"), ("低", "low")):
            self.severity_combo.addItem(label, val)
        self.severity_combo.currentIndexChanged.connect(lambda _i: self._load_findings())
        head_row.addWidget(self.severity_combo)
        l3.addLayout(head_row)

        self.finding_stats = QLabel("")
        self.finding_stats.setStyleSheet(
            f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
        l3.addWidget(self.finding_stats)

        self.finding_table = QTableWidget(0, 7)
        self.finding_table.setHorizontalHeaderLabels(
            ["ID", "来源", "规则", "目标", "verdict", "严重度", "摘要"])
        self.finding_table.verticalHeader().setVisible(False)
        self.finding_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.finding_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.finding_table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        l3.addWidget(self.finding_table)

        btn_row = QHBoxLayout()
        self.confirm_btn = QPushButton("确认选中 finding")
        self.confirm_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.confirm_btn.clicked.connect(lambda: self._on_review("confirmed"))
        self.reject_btn = QPushButton("驳回选中 finding")
        self.reject_btn.setStyleSheet(styles.BUTTON_DANGER_STYLE)
        self.reject_btn.clicked.connect(lambda: self._on_review("rejected"))
        btn_row.addWidget(self.confirm_btn)
        btn_row.addWidget(self.reject_btn)
        btn_row.addStretch()
        self.review_status = QLabel("")
        self.review_status.setStyleSheet(f"color: {styles.COLORS['primary']}; font-size: 12px;")
        btn_row.addWidget(self.review_status)
        l3.addLayout(btn_row)
        layout.addWidget(card3)
        layout.addStretch()

        scroll.setWidget(container)
        outer.addWidget(scroll)

    # ---------- 项目联动 ----------

    def set_current_project(self, project_id):
        self.current_project_id = project_id
        self._current_import_id = None
        self.refresh()

    def set_current_user(self, user):
        self.current_user = user

    def refresh(self):
        self._load_batches()
        self._load_findings()

    # ---------- 导入 ----------

    def _on_import_clicked(self):
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先在基础信息配置中选择项目")
            return
        if self._worker and self._worker.isRunning():
            QMessageBox.information(self, "提示", "正在导入中，请稍候…")
            return
        path, _ = QFileDialog.getOpenFileName(self, "选择证据 JSON", "",
                                              "证据交换文件 (*.json);;全部文件 (*)")
        if not path:
            return
        user_id = getattr(self.current_user, "id", None)
        self.import_status.setText("导入中…")
        self._worker = EvidenceImportWorker(self.db, self.current_project_id, path, user_id)
        self._worker.import_done.connect(self._on_import_done)
        self._worker.import_error.connect(self._on_import_error)
        self._worker.start()

    def _on_import_done(self, info: dict):
        self.import_status.setText(
            f"导入完成：findings {info['findings']} 条（草稿，待逐条人工复核），"
            f"资产 {info['assets']} 条，跳过 {info['skipped']} 条；原始件已加密留存")
        QMessageBox.information(self, "导入完成",
                                f"批次 #{info['import_id']}\n"
                                f"findings {info['findings']} 条、资产 {info['assets']} 条、"
                                f"跳过 {info['skipped']} 条\n"
                                f"原始件已加密留存：{info['raw_file']}")
        self._load_batches()

    def _on_import_error(self, msg: str):
        self.import_status.setText("")
        QMessageBox.critical(self, "导入失败", msg)

    # ---------- 批次 / findings ----------

    def _load_batches(self):
        self.batch_table.setRowCount(0)
        if not self.current_project_id:
            return
        try:
            imports = self.db.list_evidence_imports(self.current_project_id)
        except Exception as e:
            QMessageBox.critical(self, "错误", f"加载批次失败：{e}")
            return
        for imp in imports:
            row = self.batch_table.rowCount()
            self.batch_table.insertRow(row)
            values = [f"#{imp['id']}", imp["source_file"], imp.get("schema_version") or "",
                      imp.get("producer_product") or "", str(imp.get("findings_rows", 0)),
                      str(imp.get("pending_count", 0)), str(imp.get("confirmed_count", 0)),
                      str(imp.get("rejected_count", 0)), str(imp.get("assets_count", 0))]
            for col, text in enumerate(values):
                self.batch_table.setItem(row, col, QTableWidgetItem(text))
        if imports:
            self._current_import_id = imports[0]["id"]

    def _on_batch_clicked(self, index):
        row = index.row()
        id_item = self.batch_table.item(row, 0)
        if id_item:
            self._current_import_id = int(id_item.text().lstrip("#"))
            self._load_findings()

    def _load_findings(self):
        self.finding_table.setRowCount(0)
        if not self.current_project_id:
            return
        status = self.status_combo.currentData()
        import_id = self._current_import_id
        try:
            findings = self.db.get_evidence_findings(
                self.current_project_id, import_id=import_id, status=status or None)
        except Exception as e:
            QMessageBox.critical(self, "错误", f"加载 finding 失败：{e}")
            return
        sev_filter = self.severity_combo.currentData()
        if sev_filter:
            findings = [f for f in findings if (f.get("severity") or "") == sev_filter]
        sev_labels = {"critical": "严重", "high": "高", "medium": "中", "low": "低"}
        pending = confirmed = rejected = critical_n = 0
        for f in findings:
            status_mark = {"pending": "待复核", "confirmed": "已确认",
                           "rejected": "已驳回"}.get(f["status"], f["status"])
            if f["status"] == "pending":
                pending += 1
            elif f["status"] == "confirmed":
                confirmed += 1
            elif f["status"] == "rejected":
                rejected += 1
            if (f.get("severity") or "") == "critical":
                critical_n += 1
            row = self.finding_table.rowCount()
            self.finding_table.insertRow(row)
            values = [str(f["id"]), f["source_type"], f.get("rule_id") or "",
                      f.get("target_text") or "", f"{f.get('verdict') or ''}/{status_mark}",
                      sev_labels.get(f.get("severity") or "", f.get("severity") or "-"),
                      (f.get("title") or "") + (f" — {f['evidence_summary']}" if f.get("evidence_summary") else "")]
            for col, text in enumerate(values):
                self.finding_table.setItem(row, col, QTableWidgetItem(text))
        self.finding_stats.setText(
            f"当前批次共 {len(findings)} 条：待复核 {pending} / 已确认 {confirmed} / "
            f"已驳回 {rejected}；其中严重级 {critical_n} 条（确认后自动转为风险）")

    def _selected_finding_id(self):
        rows = {idx.row() for idx in self.finding_table.selectedIndexes()}
        if not rows:
            return None
        item = self.finding_table.item(min(rows), 0)
        return int(item.text()) if item else None

    def _on_review(self, status: str):
        if not self.current_project_id:
            return
        fid = self._selected_finding_id()
        if not fid:
            QMessageBox.information(self, "提示", "请先选中一条 finding")
            return
        user_id = getattr(self.current_user, "id", None)
        try:
            result = self.db.review_evidence_finding(fid, status, user_id)
        except ValueError as e:
            QMessageBox.warning(self, "无法复核", str(e))
            return
        except Exception as e:
            QMessageBox.critical(self, "错误", f"复核失败：{e}")
            return
        # 整改 D18：CVE 命中时展示 CVSS → 危害程度赋值建议
        hint_text = ""
        if result.get("hazard_hint"):
            hint_text = (f"；CVSS {result['cvss']} → 建议危害程度赋值 "
                         f"{result['hazard_hint'][0]}（{result['hazard_hint'][1]}）")
        if result.get("risk_id"):
            self.review_status.setText(f"{result['message']}{hint_text} → 风险识别页可见")
        else:
            self.review_status.setText(result["message"] + hint_text)
        self._load_batches()
        self._load_findings()

    def _on_fill_assets(self):
        if not self._current_import_id:
            QMessageBox.information(self, "提示", "请先在批次表中选中一个批次")
            return
        try:
            n = self.db.fill_assets_from_import(self._current_import_id)
        except ValueError as e:
            QMessageBox.warning(self, "无法填充", str(e))
            return
        except Exception as e:
            QMessageBox.critical(self, "错误", f"填充失败：{e}")
            return
        QMessageBox.information(self, "完成", f"资产清单已填充数据资产台账（{n} 条）")
