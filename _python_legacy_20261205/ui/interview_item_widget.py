# -*- coding: utf-8 -*-
"""
调研访谈评估项组件
"""

import os
import sys
import json
import shutil
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QFileDialog,
    QComboBox,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from . import ui_styles as styles
from utils import EvidenceFileUtil
import logging

logger = logging.getLogger("dsra.ui.interview_item")


class EvidenceUploader(QThread):
    upload_progress = pyqtSignal(int, str)
    upload_complete = pyqtSignal(dict)
    upload_error = pyqtSignal(str)

    ALLOWED_FILE_TYPES = {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp",
        ".txt", ".csv", ".zip", ".rar"
    }
    MAX_FILE_SIZE = 100 * 1024 * 1024

    def __init__(self, project_id: int, result_id: int, file_path: str, user_id: int, db_manager):
        super().__init__()
        self.project_id = project_id
        self.result_id = result_id
        self.file_path = file_path
        self.user_id = user_id
        self.db_manager = db_manager

    def run(self):
        try:
            file_name = os.path.basename(self.file_path)
            file_size = os.path.getsize(self.file_path)
            file_ext = os.path.splitext(file_name)[1].lower()

            if file_ext not in self.ALLOWED_FILE_TYPES:
                self.upload_error.emit(f"不支持的文件类型：{file_ext}")
                return

            if file_size > self.MAX_FILE_SIZE:
                self.upload_error.emit("文件大小超过 100MB 限制")
                return

            self.upload_progress.emit(50, file_name)

            # A6 佐证材料自动核查（加密落盘前对原始文件解析；任何异常不影响上传）
            auto_check = None
            try:
                from tech_check_engine import run_check, serialize_result
                import json as _json
                check_result = run_check(self.file_path)
                check_data = serialize_result(check_result)
                if check_data["check_type"] != "unknown" or check_data["findings"]:
                    auto_check = _json.dumps(
                        {
                            "check_type": check_data["check_type"],
                            "rule_set_version": check_data["rule_set_version"],
                            "summary": check_data["summary"],
                            "item_verdicts": check_data["item_verdicts"],
                            "file_error": check_data["file_error"],
                        },
                        ensure_ascii=False,
                    )
            except Exception:
                auto_check = None  # 核查降级：不阻断上传流程

            upload_dir = os.path.join(os.path.dirname(self.db_manager.db_path), "evidence")
            os.makedirs(upload_dir, exist_ok=True)

            # 整改 R5：唯一落盘名（时间戳 + 内容哈希前 8 位），防同名覆盖；
            # 整改 R2a：V2 加密（随机主密钥 + 每文件随机盐）
            target_path, _content_hash, _written = EvidenceFileUtil.encrypt_to_evidence_dir(
                upload_dir, self.result_id, self.file_path, file_name
            )

            evidence_id = self.db_manager.save_evidence(
                self.project_id,
                self.result_id,
                file_name,
                target_path,
                file_size,
                file_ext.lstrip("."),
                self.user_id,
                auto_check=auto_check,
            )

            self.upload_progress.emit(100, file_name)
            self.upload_complete.emit(
                {
                    "id": evidence_id,
                    "file_name": file_name,
                    "file_path": target_path,
                    "file_size": file_size,
                    "auto_checked": bool(auto_check),
                }
            )
        except Exception as e:
            self.upload_error.emit(str(e))


# 访谈评估项内的轻量分区样式（去框化：顶部细线 + 小标题，提升阅读层次）
_C = styles.COLORS
SECTION_STYLE = f"""
    QGroupBox {{
        border: none;
        border-top: 1px solid {_C['border']};
        margin-top: 16px;
        padding-top: 12px;
        font-size: 12px;
        font-weight: 600;
        color: {_C['text_secondary']};
        background: transparent;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        subcontrol-position: top left;
        left: 0;
        padding: 0 6px 0 0;
        background-color: {_C['white']};
    }}
"""


class InterviewItemWidget(QWidget):
    """单个访谈评估项"""

    def __init__(
        self,
        item_data: Dict,
        result_data: Optional[Dict] = None,
        project_id: int = None,
        user_id: int = None,
        db_manager=None,
        tech_hint: Optional[Dict] = None,
    ):
        super().__init__()
        self.item_data = item_data or {}
        self.result_data = result_data or {}
        self.project_id = project_id
        self.user_id = user_id
        self.db_manager = db_manager
        self.tech_hint = tech_hint  # 技术核查提示（仅含已确认复核的记录）
        self.uploader = None
        self._evidence_loaded = False  # 标记证据材料是否已加载
        self._init_ui()
        if self.result_data:
            self._load_data()
            # 如果已有评估结果，立即加载证据材料
            if self.result_data.get("id"):
                self._load_evidence()
                self._evidence_loaded = True

    def _init_ui(self):
        # 评估项白卡容器（高大上：白底圆角卡片 + 细边框，与画布形成层次）
        self.setObjectName("itemCard")
        self.setStyleSheet(f"""
            QWidget#itemCard {{
                background-color: {styles.COLORS['white']};
                border: 1px solid {styles.COLORS['border']};
                border-radius: 10px;
            }}
        """)

        main_layout = QVBoxLayout()
        main_layout.setSpacing(12)
        main_layout.setContentsMargins(18, 14, 18, 14)
        self.setLayout(main_layout)

        # —— 评估项头部：编号徽章 + 维度 · 分项 + 已保存标记 ——
        header_row = QHBoxLayout()
        header_row.setSpacing(8)
        code_text = str(self.item_data.get("item_code", "") or "")
        if code_text:
            code_chip = QLabel(code_text)
            code_chip.setStyleSheet(
                f"color: {styles.COLORS['primary']}; "
                f"background-color: {styles.COLORS['primary_lighter']}; "
                "border-radius: 4px; padding: 2px 8px; "
                "font-size: 12px; font-weight: bold;")
            header_row.addWidget(code_chip)
        dim_parts = [x for x in (self.item_data.get("major_category"),
                                 self.item_data.get("sub_category")) if x]
        if dim_parts:
            dim_label = QLabel("  ·  ".join(dim_parts))
            dim_label.setStyleSheet(
                f"color: {styles.COLORS['text_muted']}; font-size: 12px;")
            header_row.addWidget(dim_label)
        header_row.addStretch()
        if self.result_data:
            saved_chip = QLabel("已保存")
            saved_chip.setStyleSheet(
                f"color: {styles.COLORS['success']}; "
                f"background-color: {styles.COLORS['success_light']}; "
                "border-radius: 4px; padding: 2px 8px; font-size: 11px;")
            header_row.addWidget(saved_chip)
        main_layout.addLayout(header_row)

        # 技术核查提示条（层次 A：仅显示已确认复核的自动判定，供人工作答参考）
        if self.tech_hint:
            hint_label = QLabel(
                f"技术核查提示（{self.tech_hint.get('verdict_label', '')}）——来自「"
                f"{self.tech_hint.get('file_name', '')}」："
                f"{self.tech_hint.get('detail', '')}\n"
                f"自动判定仅供参考，请结合现场访谈与制度查证后作答。"
            )
            hint_label.setWordWrap(True)
            hint_label.setStyleSheet(
                f"background-color: {styles.COLORS['warning_light']}; "
                "border: 1px solid #FDE68A; "
                f"border-left: 3px solid {styles.COLORS['warning']}; "
                "border-radius: 6px; padding: 8px 10px; font-size: 12px; "
                "color: #92400E;"
            )
            main_layout.addWidget(hint_label)

        # 评估项内容
        content_group = QGroupBox("评估内容")
        content_group.setStyleSheet(SECTION_STYLE)
        content_layout = QVBoxLayout()
        
        self.content_label = QLabel(self.item_data.get("content", ""))
        self.content_label.setWordWrap(True)
        self.content_label.setStyleSheet(
            f"font-size: 13px; color: {styles.COLORS['text_primary']}; padding: 5px;"
        )
        content_layout.addWidget(self.content_label)
        
        content_group.setLayout(content_layout)
        main_layout.addWidget(content_group)

        # 评估表单
        form_group = QGroupBox("评估参数")
        form_group.setStyleSheet(SECTION_STYLE)
        form_layout = QVBoxLayout()
        form_layout.setSpacing(12)
        
        # 评估对象
        obj_layout = QHBoxLayout()
        obj_label = QLabel("评估对象:")
        obj_label.setStyleSheet(
            f"font-weight: bold; font-size: 13px; color: {styles.COLORS['text_secondary']};"
        )
        obj_layout.addWidget(obj_label)
        
        self.target_combo = QComboBox()
        # 评估对象三层面：企业 / 业务系统 / 个人信息（P5）
        self.target_combo.addItems(["企业", "业务系统", "个人信息"])
        self.target_combo.setStyleSheet(styles.COMBO_STYLE)
        self.target_combo.setMinimumWidth(150)
        obj_layout.addWidget(self.target_combo)
        obj_layout.addStretch()
        form_layout.addLayout(obj_layout)
        
        # 评估结果
        result_layout = QHBoxLayout()
        result_label = QLabel("评估结果:")
        result_label.setStyleSheet(
            f"font-weight: bold; font-size: 13px; color: {styles.COLORS['text_secondary']};"
        )
        result_layout.addWidget(result_label)
        
        self.result_combo = QComboBox()
        self.result_combo.addItems(["符合", "部分符合", "不符合", "不适用"])
        self.result_combo.setStyleSheet(styles.COMBO_STYLE)
        self.result_combo.setMinimumWidth(150)
        # 评价结果语义着色（符合=绿 / 部分符合=琥珀 / 不符合=红 / 不适用=灰）
        self.result_combo.currentTextChanged.connect(self._apply_result_color)
        self._apply_result_color(self.result_combo.currentText())
        result_layout.addWidget(self.result_combo)
        result_layout.addStretch()
        form_layout.addLayout(result_layout)
        
        # 风险等级
        risk_layout = QHBoxLayout()
        risk_label = QLabel("风险等级:")
        risk_label.setStyleSheet(
            f"font-weight: bold; font-size: 13px; color: {styles.COLORS['text_secondary']};"
        )
        risk_layout.addWidget(risk_label)
        
        self.risk_combo = QComboBox()
        self.risk_combo.addItems(["高", "中", "低"])
        self.risk_combo.setStyleSheet(styles.COMBO_STYLE)
        self.risk_combo.setMinimumWidth(150)
        # 风险等级语义着色（高=红 / 中=琥珀 / 低=绿）
        self.risk_combo.currentTextChanged.connect(self._apply_risk_color)
        self._apply_risk_color(self.risk_combo.currentText())
        risk_layout.addWidget(self.risk_combo)
        risk_layout.addStretch()
        form_layout.addLayout(risk_layout)
        
        # 佐证材料
        evidence_layout = QHBoxLayout()
        evidence_label = QLabel("佐证材料:")
        evidence_label.setStyleSheet(
            f"font-weight: bold; font-size: 13px; color: {styles.COLORS['text_secondary']};"
        )
        evidence_layout.addWidget(evidence_label)
        
        self.upload_btn = QPushButton("上传佐证材料")
        self.upload_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.upload_btn.clicked.connect(self._upload_evidence)
        evidence_layout.addWidget(self.upload_btn)
        evidence_layout.addStretch()
        form_layout.addLayout(evidence_layout)
        
        # 进度条
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.progress_bar.setStyleSheet(
            f"QProgressBar {{ border: 1px solid {styles.COLORS['border']}; "
            f"border-radius: 4px; text-align: center; }} "
            f"QProgressBar::chunk {{ background-color: {styles.COLORS['primary']}; }}"
        )
        form_layout.addWidget(self.progress_bar)
        
        form_group.setLayout(form_layout)
        main_layout.addWidget(form_group)

        # 佐证材料列表
        evidence_group = QGroupBox("已上传佐证材料")
        evidence_group.setStyleSheet(SECTION_STYLE)
        evidence_layout = QVBoxLayout()
        
        self.evidence_table = QTableWidget()
        self.evidence_table.setColumnCount(3)
        self.evidence_table.setHorizontalHeaderLabels(["文件名", "大小", "操作"])
        self.evidence_table.horizontalHeader().setStretchLastSection(True)
        self.evidence_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.evidence_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.evidence_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.evidence_table.verticalHeader().setVisible(False)
        self.evidence_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.evidence_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.evidence_table.setStyleSheet(styles.TABLE_STYLE)
        evidence_layout.addWidget(self.evidence_table)
        
        evidence_group.setLayout(evidence_layout)
        main_layout.addWidget(evidence_group)

        # 备注
        note_group = QGroupBox("备注")
        note_group.setStyleSheet(SECTION_STYLE)
        note_layout = QVBoxLayout()
        
        self.note_edit = QTextEdit()
        self.note_edit.setPlaceholderText("请输入备注信息...")
        self.note_edit.setStyleSheet(styles.TEXT_EDIT_STYLE)
        self.note_edit.setMaximumHeight(100)
        note_layout.addWidget(self.note_edit)
        
        note_group.setLayout(note_layout)
        main_layout.addWidget(note_group)

        # 保存按钮（右对齐紧凑操作区）
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        self.save_btn = QPushButton("保存评估结果")
        self.save_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.save_btn.clicked.connect(self._on_save_button_clicked)
        btn_row.addWidget(self.save_btn)
        main_layout.addLayout(btn_row)

    def _apply_result_color(self, text: str):
        """评价结果下拉语义着色（颜色=结果语义，功能优先）"""
        palette = {
            "符合": styles.COLORS['success'],
            "部分符合": styles.COLORS['warning'],
            "不符合": styles.COLORS['danger'],
            "不适用": styles.COLORS['text_muted'],
        }
        color = palette.get(text, styles.COLORS['text_primary'])
        self.result_combo.setStyleSheet(
            styles.COMBO_STYLE + f"\nQComboBox {{ color: {color}; font-weight: 600; }}")

    def _apply_risk_color(self, text: str):
        """风险等级下拉语义着色"""
        palette = {
            "高": styles.COLORS['danger'],
            "中": styles.COLORS['warning'],
            "低": styles.COLORS['success'],
        }
        color = palette.get(text, styles.COLORS['text_primary'])
        self.risk_combo.setStyleSheet(
            styles.COMBO_STYLE + f"\nQComboBox {{ color: {color}; font-weight: 600; }}")

    def _on_save_button_clicked(self):
        """保存按钮点击处理（统一弹出提示）"""
        success, msg = self._save_result()
        if success:
            QMessageBox.information(self, "成功", msg)
        else:
            QMessageBox.critical(self, "错误", msg)

    def _load_data(self):
        if not self.result_data:
            return
        
        self.target_combo.setCurrentText(self.result_data.get("target_type", "企业"))
        self.result_combo.setCurrentText(self.result_data.get("result", "符合"))
        self.risk_combo.setCurrentText(self.result_data.get("risk_level", "低"))
        self.note_edit.setText(self.result_data.get("notes", ""))

    def load_evidence_lazy(self):
        """延迟加载证据材料，供父组件在显示时调用
        
        此方法避免初始化时大量数据库查询，只在需要显示时才加载。
        如果证据材料已加载过，则不会重复加载。
        """
        if self._evidence_loaded:
            return
        
        result_id = self.result_data.get("id")
        if result_id:
            self._load_evidence()
            self._evidence_loaded = True

    def _load_evidence(self):
        result_id = self.result_data.get("id")
        if not result_id or not self.db_manager:
            return

        try:
            materials = self.db_manager.get_evidence_materials(result_id)
            self._update_evidence_table(materials)
        except Exception as e:
            logger.warning("加载佐证材料失败：%s", e)

    def _update_evidence_table(self, materials: List[Dict]):
        self.evidence_table.setRowCount(len(materials))
        for row, material in enumerate(materials):
            file_id = material.get("id")
            file_name = material.get("file_name", "")
            file_size = material.get("file_size", 0)
            file_path = material.get("file_path", "")

            name_item = QTableWidgetItem(file_name)
            name_item.setData(Qt.ItemDataRole.UserRole, file_id)
            # A6：展示自动核查摘要（工具提示），不改变人工作答流程
            auto_check_raw = material.get("auto_check")
            if auto_check_raw:
                try:
                    auto_check = json.loads(auto_check_raw)
                    summary = auto_check.get("summary") or {}
                    check_type_names = {
                        "config_baseline": "配置基线",
                        "account_privilege": "账号权限",
                    }
                    type_name = check_type_names.get(
                        auto_check.get("check_type"), auto_check.get("check_type"))
                    tip = (
                        f"自动核查（{type_name}）：符合 {summary.get('pass', 0)} 项，"
                        f"部分符合 {summary.get('partial', 0)} 项，"
                        f"不符合 {summary.get('fail', 0)} 项，"
                        f"需人工 {summary.get('not_found', 0) + summary.get('error', 0)} 项\n"
                        f"（自动判定仅供参考，请人工核实后作答）"
                    )
                    if auto_check.get("file_error"):
                        tip += f"\n解析异常：{auto_check['file_error']}"
                except (ValueError, TypeError):
                    tip = "已自动核查"
                name_item.setText(f"{file_name}  【已自动核查】")
                name_item.setToolTip(tip)
            self.evidence_table.setItem(row, 0, name_item)
            self.evidence_table.setItem(row, 1, QTableWidgetItem(self._format_file_size(file_size)))

            btn_widget = QWidget()
            btn_layout = QHBoxLayout()
            btn_layout.setContentsMargins(4, 0, 4, 0)

            view_btn = QPushButton("查看")
            view_btn.setStyleSheet(
                styles.button_compact_style(
                    styles.COLORS['primary'], styles.COLORS['primary_hover']
                )
            )
            view_btn.clicked.connect(lambda _=False, path=file_path: self._view_evidence(path))
            btn_layout.addWidget(view_btn)

            del_btn = QPushButton("删除")
            del_btn.setStyleSheet(
                styles.button_compact_style(
                    styles.COLORS['danger'], styles.COLORS['danger_hover']
                )
            )
            del_btn.clicked.connect(lambda _=False, eid=file_id: self._delete_evidence(eid))
            btn_layout.addWidget(del_btn)

            btn_widget.setLayout(btn_layout)
            self.evidence_table.setCellWidget(row, 2, btn_widget)

    def _format_file_size(self, size_bytes: int) -> str:
        if size_bytes < 1024:
            return f"{size_bytes} B"
        if size_bytes < 1024 * 1024:
            return f"{size_bytes / 1024:.2f} KB"
        if size_bytes < 1024 * 1024 * 1024:
            return f"{size_bytes / (1024 * 1024):.2f} MB"
        return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"

    def _upload_evidence(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "选择佐证材料", "", "所有文件 (*.*)")
        if not file_path:
            return

        # 检查文件是否存在
        if not os.path.exists(file_path):
            QMessageBox.critical(self, "错误", f"文件不存在：{file_path}")
            return

        # 检查文件扩展名
        file_ext = os.path.splitext(file_path)[1].lower()
        if file_ext not in EvidenceUploader.ALLOWED_FILE_TYPES:
            QMessageBox.warning(self, "提示", f"不支持的文件类型：{file_ext}\n\n支持的类型：{', '.join(sorted(EvidenceUploader.ALLOWED_FILE_TYPES))}")
            return

        # 检查文件大小
        file_size = os.path.getsize(file_path)
        if file_size > EvidenceUploader.MAX_FILE_SIZE:
            QMessageBox.warning(self, "提示", f"文件大小超过 100MB 限制（当前：{file_size / (1024 * 1024):.1f}MB）")
            return

        if not self.result_data.get("id"):
            self._save_result()
            if not self.result_data.get("id"):
                QMessageBox.warning(self, "提示", "请先保存评估结果，再上传佐证材料")
                return

        self.upload_btn.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(0)

        self.uploader = EvidenceUploader(
            self.project_id,
            self.result_data["id"],
            file_path,
            self.user_id,
            self.db_manager,
        )
        self.uploader.upload_progress.connect(self._on_upload_progress)
        self.uploader.upload_complete.connect(self._on_upload_complete)
        self.uploader.upload_error.connect(self._on_upload_error)
        self.uploader.start()

    def _on_upload_progress(self, progress: int, file_name: str):
        self.progress_bar.setValue(progress)

    def _on_upload_complete(self, result: Dict):
        self.upload_btn.setEnabled(True)
        self.progress_bar.setVisible(False)
        QMessageBox.information(self, "成功", f"文件上传成功：{result['file_name']}")
        self._load_evidence()

    def _on_upload_error(self, error: str):
        self.upload_btn.setEnabled(True)
        self.progress_bar.setVisible(False)
        QMessageBox.critical(self, "错误", f"文件上传失败：{error}")

    def _view_evidence(self, file_path: str):
        try:
            # 检查文件是否存在
            if not os.path.exists(file_path):
                # 如果文件不存在，尝试从当前目录的 evidence 文件夹查找
                file_name = os.path.basename(file_path)
                alt_path = os.path.join(os.path.dirname(self.db_manager.db_path), "evidence", file_name)
                if os.path.exists(alt_path):
                    file_path = alt_path
                else:
                    QMessageBox.critical(self, "错误", f"文件不存在：\n{file_path}\n\n请确认文件是否已被移动或删除。")
                    return
            
            # 加密证据先解密到临时文件再打开（历史明文文件原样打开，进程退出自动清理）
            open_path = EvidenceFileUtil.open_for_view(file_path)
            if os.name == "nt":
                os.startfile(open_path)
            elif sys.platform == "darwin":
                import subprocess
                subprocess.call(["open", open_path])
            else:
                import subprocess
                subprocess.call(["xdg-open", open_path])
        except Exception as e:
            QMessageBox.critical(self, "错误", f"无法打开文件：{e}\n\n文件路径：{file_path}")

    def _delete_evidence(self, evidence_id: int):
        reply = QMessageBox.question(
            self,
            "确认删除",
            "确定要删除该佐证材料吗？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        try:
            # 整改 R6：记录与落盘加密文件一并删除（消除孤儿文件）
            self.db_manager.delete_evidence(evidence_id)
            QMessageBox.information(self, "成功", "佐证材料已删除")
            self._load_evidence()
        except Exception as e:
            QMessageBox.critical(self, "错误", f"删除失败：{e}")

    def _save_result(self):
        """保存评估结果（不弹出消息框，由调用方统一提示）

        Returns:
            tuple: (success: bool, message: str)
        """
        if not self.project_id:
            return False, "项目ID为空，请先选择项目"

        try:
            with self.db_manager._conn_ctx() as conn:
                cursor = conn.cursor()

                # 检查是否已存在
                cursor.execute('''
                    SELECT id FROM interview_results 
                    WHERE project_id = ? AND item_id = ?
                ''', (self.project_id, self.item_data.get("id")))
                existing = cursor.fetchone()

                if existing:
                    # 更新
                    cursor.execute('''
                        UPDATE interview_results 
                        SET target_type = ?, result = ?, risk_level = ?, notes = ?, updated_at = CURRENT_TIMESTAMP
                        WHERE project_id = ? AND item_id = ?
                    ''', (
                        self.target_combo.currentText(),
                        self.result_combo.currentText(),
                        self.risk_combo.currentText(),
                        self.note_edit.toPlainText(),
                        self.project_id,
                        self.item_data.get("id"),
                    ))
                    result_id = existing['id']
                else:
                    # 插入
                    cursor.execute('''
                        INSERT INTO interview_results 
                        (project_id, item_id, target_type, result, risk_level, notes, created_by)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        self.project_id,
                        self.item_data.get("id"),
                        self.target_combo.currentText(),
                        self.result_combo.currentText(),
                        self.risk_combo.currentText(),
                        self.note_edit.toPlainText(),
                        self.user_id,
                    ))
                    result_id = cursor.lastrowid

            self.result_data = {
                "id": result_id,
                "target_type": self.target_combo.currentText(),
                "result": self.result_combo.currentText(),
                "risk_level": self.risk_combo.currentText(),
                "notes": self.note_edit.toPlainText(),
            }

            # 保存成功后加载证据材料
            self._load_evidence()
            self._evidence_loaded = True

            return True, "保存成功"
        except Exception as e:
            return False, f"保存失败：{e}"

    def apply_saved_state(self, result_id):
        """批量保存成功后同步本地状态（P3：不重复开库连接）"""
        self.result_data = {
            "id": result_id,
            "target_type": self.target_combo.currentText(),
            "result": self.result_combo.currentText(),
            "risk_level": self.risk_combo.currentText(),
            "notes": self.note_edit.toPlainText(),
        }
        # 保存成功后加载证据材料
        self._load_evidence()
        self._evidence_loaded = True

    def get_data(self) -> Dict:
        return {
            "item_id": self.item_data.get("id"),
            "item_code": self.item_data.get("item_code"),
            "content": self.item_data.get("content"),
            "target_type": self.target_combo.currentText(),
            "result": self.result_combo.currentText(),
            "risk_level": self.risk_combo.currentText(),
            "notes": self.note_edit.toPlainText(),
        }
