# -*- coding: utf-8 -*-
"""
单机版数据安全风险评估软件 - 操作日志审计对话框（P1 新增）

提供操作日志的条件查询、分页浏览与 CSV 导出。
入口由主窗口按角色控制（仅管理员可见"系统(S) → 日志审计"菜单项）。
"""

import csv
import os
from datetime import datetime

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel,
    QComboBox, QLineEdit, QDateEdit, QCheckBox, QPushButton,
    QTableWidget, QTableWidgetItem, QMessageBox, QFileDialog,
    QHeaderView, QAbstractItemView, QGroupBox
)
from PyQt6.QtCore import QDate, Qt
from . import ui_styles as styles

# 操作类型下拉项（覆盖 log_operation 实际写入的全部类型）
OPERATION_TYPES = [
    "create", "update", "delete", "export", "import",
    "login", "backup", "restore",
]

PAGE_SIZE = 100


def export_logs_to_csv(rows, file_path):
    """将操作日志记录导出为 CSV（UTF-8 BOM，便于 Excel 直接打开）

    Args:
        rows: get_operation_logs 返回的记录 dict 列表（含 username）
        file_path: 目标 CSV 文件路径

    Returns:
        int: 导出的数据行数（不含表头）
    """
    headers = ["时间", "用户", "操作类型", "模块", "操作内容", "结果", "IP地址"]
    keys = ["created_at", "username", "operation_type", "operation_module",
            "operation_content", "operation_result", "ip_address"]
    with open(file_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        for row in rows:
            writer.writerow(
                ["" if row.get(k) is None else str(row.get(k)) for k in keys]
            )
    return len(rows)


class LogAuditDialog(QDialog):
    """操作日志审计对话框：查询 / 分页 / CSV 导出"""

    def __init__(self, db_manager, current_user, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.current_user = current_user
        self.current_page = 1
        self.total_pages = 1
        self.total_count = 0

        self.setWindowTitle("日志审计")
        self.resize(980, 620)
        self._init_ui()
        self._load_users()
        self._query(1)

    # ---------- 界面构建 ----------
    def _init_ui(self):
        layout = QVBoxLayout(self)

        filter_group = QGroupBox("查询条件")
        grid = QGridLayout(filter_group)

        grid.addWidget(QLabel("用户:"), 0, 0)
        self.user_combo = QComboBox()
        grid.addWidget(self.user_combo, 0, 1)

        grid.addWidget(QLabel("操作类型:"), 0, 2)
        self.type_combo = QComboBox()
        self.type_combo.addItem("-- 全部类型 --", None)
        for t in OPERATION_TYPES:
            self.type_combo.addItem(t, t)
        grid.addWidget(self.type_combo, 0, 3)

        grid.addWidget(QLabel("模块(模糊):"), 0, 4)
        self.module_edit = QLineEdit()
        self.module_edit.setPlaceholderText("如 system / interview")
        grid.addWidget(self.module_edit, 0, 5)

        self.start_check = QCheckBox("起始:")
        self.start_date = QDateEdit()
        self.start_date.setCalendarPopup(True)
        self.start_date.setDisplayFormat("yyyy-MM-dd")
        self.start_date.setDate(QDate.currentDate().addMonths(-1))
        grid.addWidget(self.start_check, 1, 0)
        grid.addWidget(self.start_date, 1, 1)

        self.end_check = QCheckBox("截止:")
        self.end_date = QDateEdit()
        self.end_date.setCalendarPopup(True)
        self.end_date.setDisplayFormat("yyyy-MM-dd")
        self.end_date.setDate(QDate.currentDate())
        grid.addWidget(self.end_check, 1, 2)
        grid.addWidget(self.end_date, 1, 3)

        self.query_btn = QPushButton("查询")
        self.query_btn.clicked.connect(lambda: self._query(1))
        grid.addWidget(self.query_btn, 1, 4)

        self.reset_btn = QPushButton("重置")
        self.reset_btn.clicked.connect(self._reset_filters)
        grid.addWidget(self.reset_btn, 1, 5)

        # 整改 O15：操作日志哈希链完整性校验
        self.verify_chain_btn = QPushButton("完整性校验")
        self.verify_chain_btn.clicked.connect(self._verify_chain)
        grid.addWidget(self.verify_chain_btn, 1, 6)

        layout.addWidget(filter_group)

        # 日志表格
        self.log_table = QTableWidget(0, 6)
        self.log_table.setHorizontalHeaderLabels(
            ["时间", "用户", "操作类型", "模块", "操作内容", "结果"]
        )
        self.log_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.log_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        header = self.log_table.horizontalHeader()
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.log_table.setColumnWidth(0, 150)
        self.log_table.setColumnWidth(1, 100)
        self.log_table.setColumnWidth(2, 90)
        self.log_table.setColumnWidth(3, 110)
        self.log_table.setColumnWidth(5, 80)
        layout.addWidget(self.log_table)

        # 分页 + 导出
        bottom = QHBoxLayout()
        self.page_label = QLabel("第 1 / 1 页，共 0 条")
        bottom.addWidget(self.page_label)
        self.prev_btn = QPushButton("上一页")
        self.prev_btn.clicked.connect(lambda: self._query(self.current_page - 1))
        bottom.addWidget(self.prev_btn)
        self.next_btn = QPushButton("下一页")
        self.next_btn.clicked.connect(lambda: self._query(self.current_page + 1))
        bottom.addWidget(self.next_btn)
        bottom.addStretch()
        self.export_btn = QPushButton("导出当前筛选结果 (CSV)")
        self.export_btn.clicked.connect(self._export_csv)
        bottom.addWidget(self.export_btn)
        self.close_btn = QPushButton("关闭")
        self.close_btn.clicked.connect(self.accept)
        bottom.addWidget(self.close_btn)
        layout.addLayout(bottom)

    # ---------- 数据加载 ----------
    def _load_users(self):
        """加载活跃用户列表供筛选"""
        try:
            self.user_combo.addItem("-- 全部用户 --", None)
            conn = self.db._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT id, username FROM users WHERE is_active = 1 ORDER BY id"
                )
                for row in cursor.fetchall():
                    self.user_combo.addItem(row['username'], row['id'])
            finally:
                self.db._close_conn(conn)
        except Exception as e:
            QMessageBox.warning(self, "提示", f"加载用户列表失败: {e}")

    def _current_filters(self):
        """收集当前筛选条件（与 get_operation_logs 参数名对应）"""
        return {
            "user_id": self.user_combo.currentData(),
            "operation_type": self.type_combo.currentData(),
            "operation_module": self.module_edit.text().strip() or None,
            "start_date": self.start_date.date().toString("yyyy-MM-dd") if self.start_check.isChecked() else None,
            "end_date": self.end_date.date().toString("yyyy-MM-dd") if self.end_check.isChecked() else None,
        }

    def _reset_filters(self):
        self.user_combo.setCurrentIndex(0)
        self.type_combo.setCurrentIndex(0)
        self.module_edit.clear()
        self.start_check.setChecked(False)
        self.end_check.setChecked(False)
        self._query(1)

    def _verify_chain(self):
        """整改 O15：操作日志哈希链全链完整性校验（防篡改审计）"""
        try:
            result = self.db.verify_operation_log_chain()
        except Exception as e:
            QMessageBox.critical(self, "错误", f"校验执行失败：{e}")
            return
        if result["ok"]:
            QMessageBox.information(
                self, "完整性校验",
                f"校验通过：{result['checked']} 条带哈希日志的哈希链完整，\n"
                "未发现篡改迹象。")
        else:
            broken_text = "、".join(str(i) for i in result["broken"][:20])
            QMessageBox.warning(
                self, "完整性校验警告",
                f"发现 {len(result['broken'])} 条记录的哈希链不匹配！\n"
                f"疑似被篡改的记录 ID：{broken_text}\n"
                "请立即核查数据库访问记录并上报。")

    def _query(self, page):
        """按当前条件查询指定页"""
        page = max(int(page), 1)
        try:
            rows, total = self.db.get_operation_logs(
                page=page, page_size=PAGE_SIZE, **self._current_filters()
            )
        except Exception as e:
            QMessageBox.critical(self, "错误", f"查询日志失败: {e}")
            return

        self.total_count = total
        self.total_pages = max((total + PAGE_SIZE - 1) // PAGE_SIZE, 1)
        self.current_page = min(page, self.total_pages)

        self.log_table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            values = [
                row.get('created_at') or '',
                row.get('username') or f"用户#{row.get('user_id')}",
                row.get('operation_type') or '',
                row.get('operation_module') or '',
                row.get('operation_content') or '',
                row.get('operation_result') or '',
            ]
            for c, v in enumerate(values):
                self.log_table.setItem(r, c, QTableWidgetItem(str(v)))

        self.page_label.setText(
            f"第 {self.current_page} / {self.total_pages} 页，共 {self.total_count} 条"
        )
        self.prev_btn.setEnabled(self.current_page > 1)
        self.next_btn.setEnabled(self.current_page < self.total_pages)

    # ---------- 导出 ----------
    def _collect_all_rows(self):
        """循环分页拉取当前筛选条件的全部记录"""
        filters = self._current_filters()
        rows, total = [], 0
        page = 1
        while True:
            batch, total = self.db.get_operation_logs(
                page=page, page_size=PAGE_SIZE, **filters
            )
            rows.extend(batch)
            if not batch or len(rows) >= total:
                break
            page += 1
        return rows, total

    def _export_csv(self):
        """导出当前筛选结果为 CSV 并记录审计日志"""
        try:
            rows, total = self._collect_all_rows()
        except Exception as e:
            QMessageBox.critical(self, "错误", f"读取日志数据失败: {e}")
            return

        if not total:
            QMessageBox.information(self, "提示", "当前筛选条件下没有可导出的日志。")
            return

        default_name = f"operation_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        file_path, _ = QFileDialog.getSaveFileName(
            self, "导出日志", default_name, "CSV 文件 (*.csv);;所有文件 (*.*)"
        )
        if not file_path:
            return
        if not file_path.lower().endswith('.csv'):
            file_path += '.csv'

        try:
            count = export_logs_to_csv(rows, file_path)
        except Exception as e:
            QMessageBox.critical(self, "导出失败", f"导出失败: {e}")
            return

        # 导出行为本身写入审计日志
        try:
            uid = getattr(self.current_user, 'id', None) if self.current_user else None
            if uid:
                self.db.log_operation(
                    uid, 'export', '日志审计',
                    f"导出操作日志 {count} 条: {os.path.basename(file_path)}", 'success'
                )
        except Exception:
            pass  # 日志记录失败不影响导出结果

        QMessageBox.information(self, "导出成功", f"已导出 {count} 条日志到:\n{file_path}")
