# -*- coding: utf-8 -*-
"""
单机版数据安全风险评估软件 - 调研访谈模块（性能优化版）
"""

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QComboBox,
    QPushButton, QMessageBox, QScrollArea, QTabWidget,
    QProgressDialog, QTableWidget, QTableWidgetItem, QHeaderView,
    QDialog, QLineEdit, QTextEdit, QFormLayout, QDialogButtonBox,
    QMenu, QApplication, QFileDialog
)
from datetime import datetime
import json
import os

from .interview_item_widget import InterviewItemWidget
from . import ui_styles as styles
from .data_asset_dialog import DataAssetDialog


class AssessmentItemsLoader(QThread):
    """后台加载评估项线程（整改 R3：支持协作式取消，禁用 terminate）"""
    finished = pyqtSignal(list, list)  # items, results
    error = pyqtSignal(str)

    def __init__(self, db, project_id, major_category):
        super().__init__()
        self.db = db
        self.project_id = project_id
        self.major_category = major_category
        self._cancelled = False

    def request_cancel(self):
        """请求取消（在下一个检查点生效，不强行杀线程）"""
        self._cancelled = True

    def run(self):
        try:
            if self._cancelled:
                return
            # 使用不带锁的方法，后台线程独立访问数据库
            items = self.db.get_interview_items_unlocked(major_category=self.major_category)
            if self._cancelled:
                return
            results = []
            if self.project_id:
                results = self.db.get_interview_results_unlocked(self.project_id, self.major_category)
            if self._cancelled:
                return
            self.finished.emit(items, results)
        except Exception as e:
            if not self._cancelled:
                self.error.emit(str(e))


class TechCheckRunner(QThread):
    """后台技术核查线程：逐个文件解析 → 结果入库（不阻塞UI）

    整改 R3：支持协作式取消——取消后当前文件解析完成即停止，
    未入库的文件跳过；禁用 QThread.terminate() 强杀。
    """
    check_done = pyqtSignal(int, list)   # 成功核查数, 结果摘要列表
    check_error = pyqtSignal(str)

    def __init__(self, file_paths, project_id, user_id, db_manager, source_type="manual_import"):
        super().__init__()
        self.file_paths = file_paths
        self.project_id = project_id
        self.user_id = user_id
        self.db = db_manager
        self.source_type = source_type
        self._cancelled = False

    def request_cancel(self):
        """请求取消（在文件边界/扫描分块检查点生效）"""
        self._cancelled = True

    def run(self):
        import json as _json
        try:
            from sensitive_scanner import run_check_with_fallback
            from tech_check_engine import serialize_result
        except Exception as e:
            self.check_error.emit(f"核查引擎加载失败：{e}")
            return
        saved = []
        try:
            for path in self.file_paths:
                if self._cancelled:
                    break
                result = run_check_with_fallback(path, cancel_check=lambda: self._cancelled)
                data = serialize_result(result)
                new_id = self.db.save_tech_check_result(
                    self.project_id,
                    data["check_type"],
                    self.source_type,
                    data["file_name"],
                    data["file_hash"],
                    _json.dumps(data["rule_set_names"], ensure_ascii=False),
                    data["rule_set_version"],
                    _json.dumps(data["summary"], ensure_ascii=False),
                    _json.dumps(data["item_verdicts"], ensure_ascii=False),
                    _json.dumps(data["findings"], ensure_ascii=False),
                    data["file_error"],
                    self.user_id,
                )
                saved.append({"id": new_id, **data})

                # 整改 D23：fail/partial/error 级 finding 同步入统一复核工作流
                # （evidence_findings，source_type=check_type），供“证据导入”页复核
                try:
                    for f in data["findings"]:
                        verdict = (f.get("verdict") or "").lower()
                        if verdict not in ("fail", "partial", "error"):
                            continue
                        self.db.save_evidence_finding(
                            import_id=None,
                            project_id=self.project_id,
                            source_type=data["check_type"] or "tech_check",
                            category="config_baseline",
                            rule_id=f.get("rule_id") or "",
                            item_code=f.get("item_code") or "",
                            verdict=verdict,
                            severity="medium",
                            title=f.get("name") or f.get("rule_id") or "技术核查发现",
                            evidence_summary=f.get("detail") or "",
                            target_text=os.path.basename(path),
                        )
                except Exception:
                    pass  # 复核草稿写入失败不影响核查主流程
            self.check_done.emit(len(saved), saved)
        except Exception as e:
            self.check_error.emit(str(e))


class InterviewWidget(QWidget):
    """调研访谈组件（性能优化版）"""

    def __init__(self, db_manager, current_user, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.current_user = current_user
        self.current_project_id = None
        self.assessment_items = {}
        self._loader = None  # 当前加载线程
        self._init_ui()
        self._load_projects()
        self._load_major_categories()

    def _init_ui(self):
        main_layout = QVBoxLayout()
        main_layout.setSpacing(0)
        main_layout.setContentsMargins(0, 0, 0, 0)

        header = QWidget()
        header.setStyleSheet(
            f"background-color: {styles.COLORS['subtle']}; "
            f"border-bottom: 1px solid {styles.COLORS['border']}; padding: 10px 20px;"
        )
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)

        title = QLabel("调研访谈")
        title.setFont(QFont("Microsoft YaHei", 14, QFont.Weight.Bold))
        header_layout.addWidget(title)
        header_layout.addStretch()

        header_layout.addWidget(QLabel("当前项目:"))
        self.project_combo = QComboBox()
        self.project_combo.setMinimumWidth(240)
        self.project_combo.setStyleSheet(styles.COMBO_STYLE)
        self.project_combo.setEnabled(False)
        header_layout.addWidget(self.project_combo)

        main_layout.addWidget(header)

        self.tab_widget = QTabWidget()
        self.tab_widget.currentChanged.connect(self._on_tab_changed)

        overview_tab = QWidget()
        overview_layout = QVBoxLayout(overview_tab)
        overview_layout.setContentsMargins(20, 20, 20, 20)

        note = QLabel(
            "本模块围绕基础信息配置中选定的当前项目开展访谈评估。\n"
            "请先在「基础信息配置」中选择项目，再在本页完成访谈评估结果填写。"
        )
        note.setWordWrap(True)
        note.setStyleSheet(
            f"background-color: {styles.COLORS['info_light']}; "
            f"border: 1px solid #BAE6FD; border-radius: 6px; padding: 14px;"
        )
        overview_layout.addWidget(note)
        overview_layout.addStretch()
        self.tab_widget.addTab(overview_tab, "调研说明")

        assessment_tab = QWidget()
        assessment_layout = QVBoxLayout(assessment_tab)
        assessment_layout.setContentsMargins(20, 20, 20, 20)
        assessment_layout.setSpacing(12)

        top_row = QHBoxLayout()
        top_row.addWidget(QLabel("当前项目:"))
        self.assessment_project_combo = QComboBox()
        self.assessment_project_combo.setMinimumWidth(260)
        self.assessment_project_combo.setEnabled(False)
        top_row.addWidget(self.assessment_project_combo)

        top_row.addSpacing(20)
        top_row.addWidget(QLabel("评估大项:"))
        self.major_category_combo = QComboBox()
        self.major_category_combo.currentIndexChanged.connect(self._on_category_changed)
        top_row.addWidget(self.major_category_combo)

        self.save_btn = QPushButton("保存当前项目访谈评估")
        self.save_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.save_btn.clicked.connect(self._save_all_results)
        top_row.addWidget(self.save_btn)

        self.export_worksheet_btn = QPushButton("导出评估底稿(CSV)")
        self.export_worksheet_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.export_worksheet_btn.clicked.connect(self._export_assessment_worksheet)
        top_row.addWidget(self.export_worksheet_btn)

        top_row.addStretch()
        assessment_layout.addLayout(top_row)

        self.status_label = QLabel("请先在基础信息配置中选择项目")
        self.status_label.setStyleSheet(
            f"font-size: 12px; color: {styles.COLORS['text_secondary']};"
        )
        assessment_layout.addWidget(self.status_label)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(styles.SCROLL_STYLE)

        self.assessment_container = QWidget()
        self.assessment_container_layout = QVBoxLayout()
        self.assessment_container_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        # 评估项卡片之间的留白（白卡样式下需要间距分隔）
        self.assessment_container_layout.setSpacing(12)
        self.assessment_container_layout.setContentsMargins(4, 8, 4, 12)
        self.assessment_container.setLayout(self.assessment_container_layout)
        scroll.setWidget(self.assessment_container)
        assessment_layout.addWidget(scroll)

        # 数据资产调研选项卡（放在访谈评估前面）
        data_asset_tab = self._create_data_asset_tab()
        self.tab_widget.addTab(data_asset_tab, "数据资产调研")

        self.tab_widget.addTab(assessment_tab, "访谈评估")

        # 技术核查选项卡（层次A：A1配置基线核查 / A2账号权限分析 / A6佐证材料自动核查）
        tech_check_tab = self._create_tech_check_tab()
        self.tab_widget.addTab(tech_check_tab, "技术核查")

        main_layout.addWidget(self.tab_widget)
        self.setLayout(main_layout)

    def _load_projects(self):
        try:
            with self.db._conn_ctx() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT id, name, organization FROM projects WHERE status != 'deleted' ORDER BY id DESC"
                )
                projects = cursor.fetchall()

            blocked_main = self.project_combo.blockSignals(True)
            blocked_assessment = self.assessment_project_combo.blockSignals(True)
            blocked_data_asset = getattr(self, 'data_asset_project_combo', None) and self.data_asset_project_combo.blockSignals(True)
            self.project_combo.clear()
            self.assessment_project_combo.clear()
            if hasattr(self, 'data_asset_project_combo'):
                self.data_asset_project_combo.clear()
            if hasattr(self, 'tech_check_project_combo'):
                self.tech_check_project_combo.clear()
            self.project_combo.addItem("-- 请在基础信息配置中选择项目 --", None)
            self.assessment_project_combo.addItem("-- 请在基础信息配置中选择项目 --", None)
            if hasattr(self, 'data_asset_project_combo'):
                self.data_asset_project_combo.addItem("-- 请在基础信息配置中选择项目 --", None)
            if hasattr(self, 'tech_check_project_combo'):
                self.tech_check_project_combo.addItem("-- 请在基础信息配置中选择项目 --", None)

            for project in projects:
                label = f"{project['name']} ({project['organization'] or '未填写'})"
                self.project_combo.addItem(label, project['id'])
                self.assessment_project_combo.addItem(label, project['id'])
                if hasattr(self, 'data_asset_project_combo'):
                    self.data_asset_project_combo.addItem(label, project['id'])
                if hasattr(self, 'tech_check_project_combo'):
                    self.tech_check_project_combo.addItem(label, project['id'])

            self.project_combo.blockSignals(blocked_main)
            self.assessment_project_combo.blockSignals(blocked_assessment)
            if hasattr(self, 'data_asset_project_combo') and blocked_data_asset:
                self.data_asset_project_combo.blockSignals(False)
            self._sync_project_combos()
        except Exception as e:
            QMessageBox.warning(self, "错误", f"加载项目列表失败: {e}")

    def _load_major_categories(self):
        try:
            items = self.db.get_interview_items()
            categories = sorted({item['major_category'] for item in items if item.get('major_category')})
            self.major_category_combo.clear()
            self.major_category_combo.addItem("-- 全部大项 --", None)
            for category in categories:
                self.major_category_combo.addItem(category, category)
            # 默认选中第一个实际分类
            if len(categories) > 0:
                self.major_category_combo.setCurrentIndex(1)
        except Exception as e:
            QMessageBox.warning(self, "错误", f"加载评估大项失败: {e}")

    def _sync_project_combos(self):
        """同步所有项目选择框"""
        combo_index = 0
        if self.current_project_id:
            for i in range(self.project_combo.count()):
                if self.project_combo.itemData(i) == self.current_project_id:
                    combo_index = i
                    break

        blocked = self.project_combo.blockSignals(True)
        self.project_combo.setCurrentIndex(combo_index)
        self.project_combo.blockSignals(blocked)

        # 同步数据资产调研的项目选择框
        data_asset_combo_index = 0
        if self.current_project_id:
            for i in range(self.data_asset_project_combo.count()):
                if self.data_asset_project_combo.itemData(i) == self.current_project_id:
                    data_asset_combo_index = i
                    break

        data_asset_blocked = self.data_asset_project_combo.blockSignals(True)
        self.data_asset_project_combo.setCurrentIndex(data_asset_combo_index)
        self.data_asset_project_combo.blockSignals(data_asset_blocked)

        blocked = self.assessment_project_combo.blockSignals(True)
        self.assessment_project_combo.setCurrentIndex(combo_index)
        self.assessment_project_combo.blockSignals(blocked)

        if hasattr(self, 'data_asset_project_combo'):
            blocked = self.data_asset_project_combo.blockSignals(True)
            self.data_asset_project_combo.setCurrentIndex(combo_index)
            self.data_asset_project_combo.blockSignals(blocked)

        # 同步技术核查的项目选择框
        if hasattr(self, 'tech_check_project_combo'):
            blocked_tech = self.tech_check_project_combo.blockSignals(True)
            self.tech_check_project_combo.setCurrentIndex(combo_index)
            self.tech_check_project_combo.blockSignals(blocked_tech)

    def set_current_project(self, project_id):
        """设置当前项目（由基础信息配置模块调用）"""
        self._load_projects()
        self.current_project_id = project_id
        self._sync_project_combos()
        self._clear_assessment_items()

        if project_id:
            self.status_label.setText(f"当前已进入项目 ID: {project_id}")
            self._load_assessment_items_async()
            # 同步加载数据资产（使用 QTimer 延迟加载，确保 UI 已就绪）
            from PyQt6.QtCore import QTimer
            QTimer.singleShot(100, self._load_data_assets)
            self._load_tech_check_results()
        else:
            self.status_label.setText("请先在基础信息配置中选择项目")
            self._load_tech_check_results()

    def _on_category_changed(self, index):
        self._clear_assessment_items()
        if self.current_project_id:
            self._load_assessment_items_async()

    def _on_tab_changed(self, index):
        """选项卡切换处理"""
        # 如果切换到数据资产调研选项卡（索引 1），且已选择项目，则加载数据
        if index == 1 and self.current_project_id:
            self._load_data_assets()
        # 切换到技术核查选项卡时刷新结果列表
        tech_tab = getattr(self, "tech_check_tab", None)
        if tech_tab is not None and self.tab_widget.indexOf(tech_tab) == index:
            self._load_tech_check_results()

    def _clear_assessment_items(self):
        """清空评估项（后台线程安全）"""
        if not hasattr(self, 'assessment_items'):
            self.assessment_items = {}
        while self.assessment_container_layout.count():
            item = self.assessment_container_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        self.assessment_items.clear()

    def _load_assessment_items_async(self):
        """后台线程加载评估项（不阻塞UI）"""
        major_category = self.major_category_combo.currentData()

        # 如果有正在加载的线程，协作式取消后等待收尾（整改 R3：不再 terminate 强杀）
        if self._loader and self._loader.isRunning():
            self._loader.request_cancel()
            self._loader.wait(3000)

        # 显示加载提示
        self.status_label.setText("正在加载评估项，请稍候...")
        self.save_btn.setEnabled(False)

        # 启动后台线程
        self._loader = AssessmentItemsLoader(self.db, self.current_project_id, major_category)
        self._loader.finished.connect(self._on_items_loaded)
        self._loader.error.connect(self._on_items_load_error)
        self._loader.start()

    def _on_items_loaded(self, items, results):
        """评估项加载完成（在主线程）"""
        self.status_label.setText(f"已加载 {len(items)} 项评估内容")
        self.save_btn.setEnabled(True)

        if not items:
            empty_label = QLabel("当前分类下暂无访谈评估项。")
            empty_label.setStyleSheet(
            f"color: {styles.COLORS['text_secondary']}; padding: 12px;"
        )
            self.assessment_container_layout.addWidget(empty_label)
            return

        # 构建 item_id -> result 映射
        results_map = {result['item_id']: result for result in results}

        # 技术核查提示（仅已确认复核的记录，按题项 code 映射）
        tech_hints = {}
        try:
            if self.current_project_id:
                tech_hints = self.db.get_tech_check_item_hints(self.current_project_id)
        except Exception:
            tech_hints = {}  # 提示加载失败不影响访谈评估主流程

        user_id = None
        if self.current_user:
            user_id = getattr(self.current_user, 'id', None)
            if user_id is None and isinstance(self.current_user, dict):
                user_id = self.current_user.get('id')

        # 分批渲染，避免一次性创建大量UI组件导致卡顿
        # 每批 20 个，用 QTimer 分批添加到布局
        # 修复：tech_hints 必须显式传参（此前在 _batch_render_items 内引用未定义变量 → NameError）
        self._batch_render_items(items, results_map, user_id, tech_hints)

    def _batch_render_items(self, items, results_map, user_id, tech_hints=None, batch_size=20, delay_ms=5):
        """分批渲染评估项，每批之间让UI有喘息机会"""
        from PyQt6.QtCore import QTimer

        self._pending_items = items
        self._pending_results = results_map
        self._pending_user_id = user_id
        self._pending_hints = tech_hints or {}
        self._batch_size = batch_size
        self._batch_index = 0

        def render_next_batch():
            start = self._batch_index
            end = min(start + self._batch_size, len(self._pending_items))
            batch = self._pending_items[start:end]

            for item in batch:
                widget = InterviewItemWidget(
                    dict(item),
                    self._pending_results.get(item['id'], {}),
                    self.current_project_id,
                    self._pending_user_id,
                    self.db,
                    tech_hint=self._pending_hints.get(item.get('item_code')),
                )
                self.assessment_items[item['id']] = widget
                self.assessment_container_layout.addWidget(widget)

            self._batch_index = end
            self.status_label.setText(f"正在加载... ({self._batch_index}/{len(self._pending_items)})")

            if self._batch_index < len(self._pending_items):
                # 还有未完成的，继续下一批
                QTimer.singleShot(delay_ms, render_next_batch)
            else:
                self.status_label.setText(f"已加载 {len(self._pending_items)} 项评估内容")

        render_next_batch()

    def _on_items_load_error(self, error_msg):
        """加载出错"""
        self.status_label.setText("加载失败")
        self.save_btn.setEnabled(True)
        QMessageBox.critical(self, "错误", f"加载访谈评估项失败：{error_msg}")

    def _export_assessment_worksheet(self):
        """导出评估底稿（风险识别工作记录，GB/T 45577-2025 8.1）为 CSV"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目")
            return

        try:
            results = self.db.get_interview_results(self.current_project_id)
            if not results:
                QMessageBox.information(self, "提示", "当前项目暂无访谈评估结果")
                return

            import csv
            project_name = ''
            try:
                conn = self.db._get_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT name FROM projects WHERE id = ?", (self.current_project_id,))
                row = cursor.fetchone()
                self.db._close_conn(conn)
                if row:
                    project_name = row['name']
            except Exception:
                pass

            default_name = f"评估底稿_{project_name or self.current_project_id}_{datetime.now().strftime('%Y%m%d')}.csv"
            file_path, _ = QFileDialog.getSaveFileName(
                self, "导出评估底稿", default_name, "CSV 文件 (*.csv);;所有文件 (*.*)"
            )
            if not file_path:
                return
            if not file_path.lower().endswith('.csv'):
                file_path += '.csv'

            with open(file_path, 'w', newline='', encoding='utf-8-sig') as f:
                writer = csv.writer(f)
                writer.writerow([
                    '序号', '评估大项', '评估分项', '评估内容', '评估对象',
                    '评估结果', '风险等级', '备注', '评价指标风险说明', '解决建议',
                ])
                for idx, r in enumerate(results, 1):
                    writer.writerow([
                        idx,
                        r.get('major_category', ''),
                        r.get('sub_category', ''),
                        r.get('content', ''),
                        r.get('assessment_object', ''),
                        r.get('result', ''),
                        r.get('risk_level', '') or '',
                        r.get('notes', '') or '',
                        r.get('risk_description', '') or '',
                        r.get('solution', '') or '',
                    ])

            QMessageBox.information(self, "成功", f"评估底稿已导出：\n{file_path}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"导出评估底稿失败：{str(e)}")

    def _export_data_assets(self):
        """导出当前类型的调研数据资产清单（7.3）为 CSV"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目")
            return

        table = self.data_asset_table
        if table.rowCount() == 0:
            QMessageBox.information(self, "提示", "当前调研类型暂无数据")
            return

        try:
            import csv
            type_name = self.data_asset_type_combo.currentText()
            project_name = ''
            try:
                conn = self.db._get_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT name FROM projects WHERE id = ?", (self.current_project_id,))
                row = cursor.fetchone()
                self.db._close_conn(conn)
                if row:
                    project_name = row['name']
            except Exception:
                pass

            default_name = f"数据资产清单_{type_name}_{project_name or self.current_project_id}.csv"
            file_path, _ = QFileDialog.getSaveFileName(
                self, "导出数据资产清单", default_name, "CSV 文件 (*.csv);;所有文件 (*.*)"
            )
            if not file_path:
                return
            if not file_path.lower().endswith('.csv'):
                file_path += '.csv'

            headers = [table.horizontalHeaderItem(c).text() if table.horizontalHeaderItem(c) else f"列{c}"
                       for c in range(table.columnCount())]
            with open(file_path, 'w', newline='', encoding='utf-8-sig') as f:
                writer = csv.writer(f)
                writer.writerow([type_name])
                writer.writerow(headers)
                for r in range(table.rowCount()):
                    writer.writerow([
                        table.item(r, c).text() if table.item(r, c) else ''
                        for c in range(table.columnCount())
                    ])

            QMessageBox.information(self, "成功", f"数据资产清单已导出：\n{file_path}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"导出数据资产清单失败：{str(e)}")

    def _open_flow_editor(self):
        """打开数据流图手工编辑画布（7.4）：拖拽布局/连线/改名，保存后报告优先使用"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目")
            return

        try:
            from .data_flow_editor import DataFlowEditorDialog
            dialog = DataFlowEditorDialog(
                self.db, self.current_project_id,
                project_name=self._get_current_project_name(), parent=self
            )
            dialog.exec()
        except Exception as e:
            QMessageBox.critical(self, "错误", f"打开数据流图编辑器失败：{str(e)}")

    def _get_current_project_name(self):
        """获取当前项目名称（用于导出文件名）"""
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT name FROM projects WHERE id = ?", (self.current_project_id,))
            row = cursor.fetchone()
            self.db._close_conn(conn)
            if row:
                return row['name']
        except Exception:
            pass
        return ''

    def _export_all_data_assets(self):
        """导出全部 7 类数据资产调研清单为多 Sheet Excel（7.3 数据资产清单输出）"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目")
            return

        try:
            from openpyxl import Workbook
            from openpyxl.styles import Font, PatternFill, Alignment
            from openpyxl.utils import get_column_letter

            specs = [
                ('结构化数据清单', self.db.get_data_asset_structured,
                 ['应用系统', '数据库名称', '数据表名称', '字段名称', '字段说明',
                  '数据量级', '数据所有方', '数据使用方', '数据管理方'],
                 ['app_system', 'database_name', 'table_name', 'field_name', 'field_description',
                  'data_volume', 'data_owner', 'data_user', 'data_manager']),
                ('非结构化数据清单', self.db.get_data_asset_unstructured,
                 ['文件路径', '文件名称', '内容描述', '文件格式', '数据量级',
                  '所有方', '使用方', '管理方'],
                 ['file_path', 'file_name', 'file_description', 'file_format',
                  'file_volume', 'file_owner', 'file_user', 'file_manager']),
                ('业务信息映射清单', self.db.get_data_asset_business_mapping,
                 ['业务分类', '业务条线', '业务活动名称', '业务信息名称',
                  '结构化映射', '非结构化映射', '数据项描述'],
                 ['business_category', 'business_line', 'business_activity', 'business_info_name',
                  'structured_mapping', 'unstructured_mapping', 'data_item_description']),
                ('数据赋值清单', self.db.get_data_asset_assignment,
                 ['数据编号', '数据名称', '所有方', '所在位置', '规模(数量)',
                  '规模(容量)', '安全等级', '重要程度'],
                 ['data_code', 'data_name', 'data_owner', 'location', 'data_scale_count',
                  'data_scale_capacity', 'security_level', 'importance_level']),
                ('数据处理活动场景清单', self.db.get_data_asset_processing_scene,
                 ['场景编号', '业务条线', '业务活动', '主体', '环境',
                  '处理活动', '流程描述', '业务信息', '数据集'],
                 ['scene_code', 'business_line', 'business_activity', 'subject', 'environment',
                  'data_processing_activity', 'business_flow_description', 'business_info_name',
                  'dataset_description']),
                ('应用系统数据流向清单', self.db.get_data_asset_flow,
                 ['场景编号', '业务信息', '数据集', '数据来源', '数据去向',
                  '数据结构', '交换协议', '交互接口', '交互类型'],
                 ['scene_code', 'business_info_name', 'dataset_description', 'data_source',
                  'data_destination', 'data_structure', 'exchange_protocol',
                  'exchange_interface', 'exchange_type']),
                ('已有安全措施清单', self.db.get_data_asset_security_measures,
                 ['措施编号', '措施名称', '措施描述', '关联场景', '措施类型',
                  '有效性', '已开展的测评/认证情况', '整改情况'],
                 ['measure_code', 'measure_name', 'measure_description', 'related_scene',
                  'measure_type', 'measure_effectiveness', 'evaluation_status',
                  'rectification_status']),
            ]

            project_name = self._get_current_project_name()
            default_name = f"数据资产清单_{project_name or self.current_project_id}.xlsx"
            file_path, _ = QFileDialog.getSaveFileName(
                self, "导出全部数据资产清单", default_name,
                "Excel 工作簿 (*.xlsx);;所有文件 (*.*)"
            )
            if not file_path:
                return
            if not file_path.lower().endswith('.xlsx'):
                file_path += '.xlsx'

            wb = Workbook()
            wb.remove(wb.active)
            header_fill = PatternFill('solid', fgColor='2563EB')
            header_font = Font(name='微软雅黑', bold=True, color='FFFFFF', size=10)
            body_font = Font(name='微软雅黑', size=10)

            total_rows = 0
            for type_name, getter, headers, keys in specs:
                data = getter(self.current_project_id) or []
                ws = wb.create_sheet(title=type_name)
                ws.append(headers)
                for cell in ws[1]:
                    cell.font = header_font
                    cell.fill = header_fill
                    cell.alignment = Alignment(horizontal='center', vertical='center')
                for item in data:
                    ws.append([str(item.get(k) or '') for k in keys])
                for row in ws.iter_rows(min_row=2):
                    for cell in row:
                        cell.font = body_font
                        cell.alignment = Alignment(vertical='center', wrap_text=True)
                # 列宽按内容粗略自适应
                for col_idx, header in enumerate(headers, 1):
                    max_len = len(header)
                    for item in data:
                        v = str(item.get(keys[col_idx - 1]) or '')
                        max_len = max(max_len, min(len(v), 40))
                    ws.column_dimensions[get_column_letter(col_idx)].width = min(42, max(10, max_len * 1.8))
                ws.freeze_panes = 'A2'
                total_rows += len(data)

            if total_rows == 0:
                QMessageBox.information(self, "提示", "全部调研类型均无数据")
                return

            wb.save(file_path)
            QMessageBox.information(self, "成功", f"数据资产清单已导出（7 类，共 {total_rows} 行）：\n{file_path}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"导出全部清单失败：{str(e)}")

    def _save_all_results(self):
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先在基础信息配置中选择项目")
            return

        # P3：批量收集表单数据，单连接事务保存（修复原逐条开闭连接的 N+1 问题）
        payloads = []
        for item_id, widget in self.assessment_items.items():
            try:
                payloads.append(widget.get_data())
            except Exception as e:
                item_content = widget.item_data.get('content', '未知项')
                QMessageBox.critical(self, "错误", f"读取「{item_content[:20]}...」数据失败: {e}")
                return

        user_id = None
        if self.current_user:
            user_id = self.current_user.get('id') if isinstance(self.current_user, dict) \
                else getattr(self.current_user, 'id', None)

        try:
            mapping = self.db.save_interview_results_batch(
                self.current_project_id, payloads, user_id=user_id
            )
        except Exception as e:
            QMessageBox.critical(self, "错误", f"批量保存失败（整批未生效）: {e}")
            return

        # 同步各条目的本地状态（结果ID/证据懒加载）
        for item_id, widget in self.assessment_items.items():
            result_id = mapping.get(item_id)
            if result_id is not None:
                widget.apply_saved_state(result_id)

        QMessageBox.information(self, "成功", f"已保存 {len(mapping)} 条访谈评估结果")

    # ------------------------------------------------------------------
    # 技术核查（层次 A P1：A1 配置基线核查 / A2 账号权限分析）
    # ------------------------------------------------------------------

    def _create_tech_check_tab(self) -> QWidget:
        """构建技术核查选项卡：导入取证文件 → 异步解析 → 结果管理"""
        from tech_check_engine import get_rules_dir, load_rule_sets

        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        note = QLabel(
            "导入现场取证文件（数据库配置、密码策略导出、账号清单等），引擎自动对照规则库生成符合性判定草稿。\n"
            "自动判定仅供参考，请评估员逐项人工复核并点击「确认复核」后方可作为评估依据。"
        )
        note.setWordWrap(True)
        note.setStyleSheet(
            f"background-color: {styles.COLORS['info_light']}; "
            f"border: 1px solid #BAE6FD; border-radius: 6px; padding: 10px;"
        )
        layout.addWidget(note)

        top_row = QHBoxLayout()
        top_row.addWidget(QLabel("当前项目:"))
        self.tech_check_project_combo = QComboBox()
        self.tech_check_project_combo.setMinimumWidth(260)
        self.tech_check_project_combo.setEnabled(False)
        top_row.addWidget(self.tech_check_project_combo)

        self.tech_check_import_btn = QPushButton("导入取证文件")
        self.tech_check_import_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.tech_check_import_btn.clicked.connect(self._import_tech_check_files)
        top_row.addWidget(self.tech_check_import_btn)

        self.tech_check_confirm_btn = QPushButton("确认复核")
        self.tech_check_confirm_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.tech_check_confirm_btn.clicked.connect(self._confirm_selected_checks)
        top_row.addWidget(self.tech_check_confirm_btn)

        self.tech_check_delete_btn = QPushButton("删除选中")
        self.tech_check_delete_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.tech_check_delete_btn.clicked.connect(self._delete_selected_checks)
        top_row.addWidget(self.tech_check_delete_btn)

        top_row.addStretch()
        rule_dir = get_rules_dir()
        rule_count = len(load_rule_sets(rule_dir))
        rules_label = QLabel(f"规则库: {rule_count} 个规则集（{rule_dir}）")
        rules_label.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 11px;")
        top_row.addWidget(rules_label)
        layout.addLayout(top_row)

        self.tech_check_status_label = QLabel("请先在基础信息配置中选择项目")
        self.tech_check_status_label.setStyleSheet(
            f"font-size: 12px; color: {styles.COLORS['text_secondary']};"
        )
        layout.addWidget(self.tech_check_status_label)

        # 结果列表（上半区）
        self.tech_check_table = QTableWidget()
        self.tech_check_table.setColumnCount(10)
        self.tech_check_table.setHorizontalHeaderLabels([
            "核查时间", "文件名", "核查类型", "来源", "规则库版本",
            "符合", "部分符合", "不符合", "需人工", "复核状态"
        ])
        self.tech_check_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tech_check_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tech_check_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tech_check_table.setStyleSheet(styles.TABLE_STYLE)
        self.tech_check_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.tech_check_table.selectionModel().currentRowChanged.connect(self._on_check_row_selected)
        layout.addWidget(self.tech_check_table, 3)

        # 明细区（下半区）：选中记录的规则级发现
        detail_label = QLabel("核查明细（选中记录的规则级发现）:")
        detail_label.setStyleSheet(f"font-weight: bold; color: {styles.COLORS['text_primary']};")
        layout.addWidget(detail_label)

        self.tech_check_detail_table = QTableWidget()
        self.tech_check_detail_table.setColumnCount(5)
        self.tech_check_detail_table.setHorizontalHeaderLabels([
            "规则ID", "规则名称", "关联题项", "判定", "依据说明与处置建议"
        ])
        self.tech_check_detail_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tech_check_detail_table.setStyleSheet(styles.TABLE_STYLE)
        self.tech_check_detail_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        layout.addWidget(self.tech_check_detail_table, 2)

        self.tech_check_results = []
        self.tech_check_runner = None
        self.tech_check_tab = tab
        return tab

    def _import_tech_check_files(self):
        """选择并导入取证文件，后台解析入库"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先在基础信息配置中选择项目")
            return
        if self.tech_check_runner and self.tech_check_runner.isRunning():
            QMessageBox.information(self, "提示", "正在核查中，请稍候...")
            return

        paths, _ = QFileDialog.getOpenFileNames(
            self,
            "选择取证文件",
            "",
            "取证文件 (*.ini *.cnf *.conf *.cfg *.txt *.inf *.csv *.tsv *.sql *.log *.xlsx *.xlsm *.pem *.crt *.cer *.der);;全部文件 (*.*)"
        )
        if not paths:
            return

        user_id = None
        if self.current_user:
            user_id = getattr(self.current_user, "id", None)
            if user_id is None and isinstance(self.current_user, dict):
                user_id = self.current_user.get("id")

        self.tech_check_import_btn.setEnabled(False)
        self.tech_check_status_label.setText(f"正在核查 {len(paths)} 个文件...")
        self.tech_check_runner = TechCheckRunner(
            paths, self.current_project_id, user_id, self.db, "manual_import")
        self.tech_check_runner.check_done.connect(self._on_tech_check_done)
        self.tech_check_runner.check_error.connect(self._on_tech_check_error)
        self.tech_check_runner.start()

    def _on_tech_check_done(self, count, saved):
        self.tech_check_import_btn.setEnabled(True)
        self.tech_check_status_label.setText(f"本次核查完成 {count} 个文件，结果已保存为待复核草稿")
        self._load_tech_check_results()

    def _on_tech_check_error(self, error_msg):
        self.tech_check_import_btn.setEnabled(True)
        self.tech_check_status_label.setText("核查失败")
        QMessageBox.warning(self, "错误", f"技术核查失败：{error_msg}")

    def _load_tech_check_results(self):
        """加载当前项目的技术核查结果列表"""
        self.tech_check_table.setRowCount(0)
        self.tech_check_detail_table.setRowCount(0)
        self.tech_check_results = []
        if not self.current_project_id:
            self.tech_check_status_label.setText("请先在基础信息配置中选择项目")
            return
        try:
            self.tech_check_results = self.db.get_tech_check_results(self.current_project_id)
        except Exception as e:
            QMessageBox.warning(self, "错误", f"加载技术核查结果失败：{e}")
            return

        type_names = {
            "config_baseline": "配置基线",
            "account_privilege": "账号权限",
            "log_sample": "日志核查",
            "sensitive_data": "敏感数据",
            "encryption_tls": "加密与证书",
            "unknown": "未识别",
        }
        source_names = {"manual_import": "手动导入", "evidence_upload": "佐证上传"}
        status_names = {"pending_review": "待复核", "confirmed": "已确认", "rejected": "已驳回"}

        for row_data in self.tech_check_results:
            row = self.tech_check_table.rowCount()
            self.tech_check_table.insertRow(row)
            try:
                summary = json.loads(row_data.get("summary") or "{}")
            except (ValueError, TypeError):
                summary = {}

            check_type = type_names.get(row_data.get("check_type"), row_data.get("check_type") or "未知")
            created = (row_data.get("created_at") or "")[:19]
            values = [
                created,
                row_data.get("file_name", ""),
                check_type,
                source_names.get(row_data.get("source_type"), row_data.get("source_type")),
                row_data.get("rule_set_version") or "-",
                str(summary.get("pass", 0)),
                str(summary.get("partial", 0)),
                str(summary.get("fail", 0)),
                str(summary.get("not_found", 0) + summary.get("error", 0)),
                status_names.get(row_data.get("review_status"), row_data.get("review_status")),
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if col == 8 and summary.get("fail", 0) > 0:
                    item.setForeground(Qt.GlobalColor.red)
                self.tech_check_table.setItem(row, col, item)

        self.tech_check_status_label.setText(
            f"共 {len(self.tech_check_results)} 条核查记录（自动判定仅供参考，需人工复核确认）")

    def _on_check_row_selected(self, current, _previous):
        """选中结果行时展示规则级明细"""
        self.tech_check_detail_table.setRowCount(0)
        if not current.isValid() or current.row() >= len(self.tech_check_results):
            return
        row_data = self.tech_check_results[current.row()]
        try:
            findings = json.loads(row_data.get("findings") or "[]")
        except (ValueError, TypeError):
            findings = []

        verdict_colors = {
            "符合": Qt.GlobalColor.darkGreen,
            "部分符合": Qt.GlobalColor.darkYellow,
            "不符合": Qt.GlobalColor.red,
        }
        for finding in findings:
            row = self.tech_check_detail_table.rowCount()
            self.tech_check_detail_table.insertRow(row)
            verdict_label = finding.get("verdict_label", finding.get("verdict", ""))
            detail = finding.get("detail", "")
            if finding.get("advice"):
                detail = f"{detail}\n建议：{finding['advice']}"
            values = [
                finding.get("rule_id", ""),
                finding.get("rule_name", ""),
                finding.get("item_code", "") or "-",
                verdict_label,
                detail,
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if col == 3 and verdict_label in verdict_colors:
                    item.setForeground(verdict_colors[verdict_label])
                self.tech_check_detail_table.setItem(row, col, item)

    def _selected_check_row(self):
        indexes = self.tech_check_table.selectionModel().selectedRows()
        if not indexes:
            return None
        return indexes[0].row()

    def _confirm_selected_checks(self):
        """人工复核确认选中记录（草稿 → 评估依据）"""
        row = self._selected_check_row()
        if row is None:
            QMessageBox.information(self, "提示", "请先选中一条核查记录")
            return
        row_data = self.tech_check_results[row]
        if row_data.get("review_status") == "confirmed":
            QMessageBox.information(self, "提示", "该记录已确认复核")
            return
        user_id = None
        if self.current_user:
            user_id = getattr(self.current_user, "id", None)
            if user_id is None and isinstance(self.current_user, dict):
                user_id = self.current_user.get("id")
        reply = QMessageBox.question(
            self, "确认复核",
            "确认对自动判定结果进行人工复核并确认？\n确认后该结果将作为对应题项的评估参考依据。",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            self.db.update_tech_check_review(row_data["id"], "confirmed", user_id)
        except Exception as e:
            QMessageBox.warning(self, "错误", f"复核确认失败：{e}")
            return
        self._load_tech_check_results()

    def _delete_selected_checks(self):
        row = self._selected_check_row()
        if row is None:
            QMessageBox.information(self, "提示", "请先选中一条核查记录")
            return
        row_data = self.tech_check_results[row]
        reply = QMessageBox.question(
            self, "删除确认",
            f"确定删除核查记录「{row_data.get('file_name', '')}」吗？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            self.db.delete_tech_check_result(row_data["id"], self.current_project_id)
        except Exception as e:
            QMessageBox.warning(self, "错误", f"删除失败：{e}")
            return
        self._load_tech_check_results()

    def _create_data_asset_tab(self) -> QWidget:
        """创建数据资产调研选项卡"""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)

        # 顶部工具栏
        top_row = QHBoxLayout()
        top_row.addWidget(QLabel("当前项目:"))
        self.data_asset_project_combo = QComboBox()
        self.data_asset_project_combo.setMinimumWidth(260)
        self.data_asset_project_combo.setEnabled(False)
        # 不连接信号，直接使用 current_project_id
        top_row.addWidget(self.data_asset_project_combo)

        top_row.addSpacing(20)
        top_row.addWidget(QLabel("调研类型:"))
        self.data_asset_type_combo = QComboBox()
        self.data_asset_type_combo.setMinimumWidth(200)
        self.data_asset_type_combo.addItems([
            "结构化数据清单",
            "非结构化数据清单",
            "业务信息映射清单",
            "数据赋值清单",
            "数据处理活动场景清单",
            "应用系统数据流向清单",
            "已有安全措施清单"
        ])
        self.data_asset_type_combo.currentIndexChanged.connect(self._on_data_asset_type_changed)
        top_row.addWidget(self.data_asset_type_combo)

        self.data_asset_add_btn = QPushButton("新增")
        self.data_asset_add_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.data_asset_add_btn.clicked.connect(self._add_data_asset)
        top_row.addWidget(self.data_asset_add_btn)

        self.data_asset_edit_btn = QPushButton("编辑")
        self.data_asset_edit_btn.clicked.connect(self._edit_data_asset)
        top_row.addWidget(self.data_asset_edit_btn)

        self.data_asset_delete_btn = QPushButton("删除")
        self.data_asset_delete_btn.clicked.connect(self._delete_data_asset)
        top_row.addWidget(self.data_asset_delete_btn)

        self.data_asset_export_btn = QPushButton("导出清单(CSV)")
        self.data_asset_export_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.data_asset_export_btn.clicked.connect(self._export_data_assets)
        top_row.addWidget(self.data_asset_export_btn)

        self.data_asset_export_all_btn = QPushButton("导出全部清单(Excel)")
        self.data_asset_export_all_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.data_asset_export_all_btn.clicked.connect(self._export_all_data_assets)
        top_row.addWidget(self.data_asset_export_all_btn)

        self.flow_diagram_btn = QPushButton("编辑数据流图")
        self.flow_diagram_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        self.flow_diagram_btn.clicked.connect(self._open_flow_editor)
        top_row.addWidget(self.flow_diagram_btn)
        top_row.addStretch()
        layout.addLayout(top_row)

        # 表格区域
        self.data_asset_table = QTableWidget()
        self.data_asset_table.setColumnCount(10)
        self.data_asset_table.setHorizontalHeaderLabels([
            "序号", "字段 1", "字段 2", "字段 3", "字段 4",
            "字段 5", "字段 6", "字段 7", "字段 8", "字段 9"
        ])
        self.data_asset_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.data_asset_table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.data_asset_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.data_asset_table.setStyleSheet(styles.TABLE_STYLE)
        self.data_asset_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.data_asset_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.data_asset_table.customContextMenuRequested.connect(self._show_data_asset_context_menu)
        layout.addWidget(self.data_asset_table)

        # 存储当前数据
        self.data_asset_tables = {
            "结构化数据清单": None,
            "非结构化数据清单": None,
            "业务信息映射清单": None,
            "数据赋值清单": None,
            "数据处理活动场景清单": None,
            "应用系统数据流向清单": None,
            "已有安全措施清单": None
        }
        self.current_data_assets = {}

        return tab

    def _on_data_asset_type_changed(self, index):
        """调研类型切换"""
        self._load_data_assets()

    def _load_data_assets(self):
        """加载数据资产"""
        if not self.current_project_id:
            return

        asset_type = self.data_asset_type_combo.currentText()
        self.data_asset_table.setRowCount(0)

        try:
            if asset_type == "结构化数据清单":
                data = self.db.get_data_asset_structured(self.current_project_id)
                self._populate_structured_table(data)
            elif asset_type == "非结构化数据清单":
                data = self.db.get_data_asset_unstructured(self.current_project_id)
                self._populate_unstructured_table(data)
            elif asset_type == "业务信息映射清单":
                data = self.db.get_data_asset_business_mapping(self.current_project_id)
                self._populate_business_mapping_table(data)
            elif asset_type == "数据赋值清单":
                data = self.db.get_data_asset_assignment(self.current_project_id)
                self._populate_assignment_table(data)
            elif asset_type == "数据处理活动场景清单":
                data = self.db.get_data_asset_processing_scene(self.current_project_id)
                self._populate_processing_scene_table(data)
            elif asset_type == "应用系统数据流向清单":
                data = self.db.get_data_asset_flow(self.current_project_id)
                self._populate_flow_table(data)
            elif asset_type == "已有安全措施清单":
                data = self.db.get_data_asset_security_measures(self.current_project_id)
                self._populate_security_measures_table(data)
        except Exception as e:
            QMessageBox.warning(self, "错误", f"加载数据资产失败：{e}")

    def _populate_structured_table(self, data):
        """填充结构化数据表格"""
        self.data_asset_table.setColumnCount(10)
        self.data_asset_table.setHorizontalHeaderLabels([
            "序号", "应用系统", "数据库名称", "数据表名称", "字段名称",
            "字段说明", "数据量级", "数据所有方", "数据使用方", "数据管理方"
        ])
        for i, item in enumerate(data, 1):
            row = self.data_asset_table.rowCount()
            self.data_asset_table.insertRow(row)
            
            # 创建序号项并存储数据库 ID
            id_item = QTableWidgetItem(str(i))
            id_item.setData(Qt.ItemDataRole.UserRole, item.get('id'))
            self.data_asset_table.setItem(row, 0, id_item)
            
            self.data_asset_table.setItem(row, 1, QTableWidgetItem(item.get('app_system', '')))
            self.data_asset_table.setItem(row, 2, QTableWidgetItem(item.get('database_name', '')))
            self.data_asset_table.setItem(row, 3, QTableWidgetItem(item.get('table_name', '')))
            self.data_asset_table.setItem(row, 4, QTableWidgetItem(item.get('field_name', '')))
            self.data_asset_table.setItem(row, 5, QTableWidgetItem(item.get('field_description', '')))
            self.data_asset_table.setItem(row, 6, QTableWidgetItem(item.get('data_volume', '')))
            self.data_asset_table.setItem(row, 7, QTableWidgetItem(item.get('data_owner', '')))
            self.data_asset_table.setItem(row, 8, QTableWidgetItem(item.get('data_user', '')))
            self.data_asset_table.setItem(row, 9, QTableWidgetItem(item.get('data_manager', '')))

    def _populate_unstructured_table(self, data):
        """填充非结构化数据表格"""
        self.data_asset_table.setColumnCount(9)
        self.data_asset_table.setHorizontalHeaderLabels([
            "序号", "文件路径", "文件名称", "内容描述", "文件格式",
            "数据量级", "所有方", "使用方", "管理方"
        ])
        for i, item in enumerate(data, 1):
            row = self.data_asset_table.rowCount()
            self.data_asset_table.insertRow(row)
            
            id_item = QTableWidgetItem(str(i))
            id_item.setData(Qt.ItemDataRole.UserRole, item.get('id'))
            self.data_asset_table.setItem(row, 0, id_item)
            
            self.data_asset_table.setItem(row, 1, QTableWidgetItem(item.get('file_path', '')))
            self.data_asset_table.setItem(row, 2, QTableWidgetItem(item.get('file_name', '')))
            self.data_asset_table.setItem(row, 3, QTableWidgetItem(item.get('file_description', '')))
            self.data_asset_table.setItem(row, 4, QTableWidgetItem(item.get('file_format', '')))
            self.data_asset_table.setItem(row, 5, QTableWidgetItem(item.get('file_volume', '')))
            self.data_asset_table.setItem(row, 6, QTableWidgetItem(item.get('file_owner', '')))
            self.data_asset_table.setItem(row, 7, QTableWidgetItem(item.get('file_user', '')))
            self.data_asset_table.setItem(row, 8, QTableWidgetItem(item.get('file_manager', '')))

    def _populate_business_mapping_table(self, data):
        """填充业务信息映射表格"""
        self.data_asset_table.setColumnCount(8)
        self.data_asset_table.setHorizontalHeaderLabels([
            "序号", "业务分类", "业务条线", "业务活动名称", "业务信息名称",
            "结构化映射", "非结构化映射", "数据项描述"
        ])
        for i, item in enumerate(data, 1):
            row = self.data_asset_table.rowCount()
            self.data_asset_table.insertRow(row)
            
            id_item = QTableWidgetItem(str(i))
            id_item.setData(Qt.ItemDataRole.UserRole, item.get('id'))
            self.data_asset_table.setItem(row, 0, id_item)
            
            self.data_asset_table.setItem(row, 1, QTableWidgetItem(item.get('business_category', '')))
            self.data_asset_table.setItem(row, 2, QTableWidgetItem(item.get('business_line', '')))
            self.data_asset_table.setItem(row, 3, QTableWidgetItem(item.get('business_activity', '')))
            self.data_asset_table.setItem(row, 4, QTableWidgetItem(item.get('business_info_name', '')))
            self.data_asset_table.setItem(row, 5, QTableWidgetItem(item.get('structured_mapping', '')))
            self.data_asset_table.setItem(row, 6, QTableWidgetItem(item.get('unstructured_mapping', '')))
            self.data_asset_table.setItem(row, 7, QTableWidgetItem(item.get('data_item_description', '')))

    def _populate_assignment_table(self, data):
        """填充数据赋值表格"""
        self.data_asset_table.setColumnCount(9)
        self.data_asset_table.setHorizontalHeaderLabels([
            "序号", "数据编号", "数据名称", "所有方", "所在位置",
            "规模 (数量)", "规模 (容量)", "安全等级", "重要程度"
        ])
        for i, item in enumerate(data, 1):
            row = self.data_asset_table.rowCount()
            self.data_asset_table.insertRow(row)
            
            id_item = QTableWidgetItem(str(i))
            id_item.setData(Qt.ItemDataRole.UserRole, item.get('id'))
            self.data_asset_table.setItem(row, 0, id_item)
            
            self.data_asset_table.setItem(row, 1, QTableWidgetItem(item.get('data_code', '')))
            self.data_asset_table.setItem(row, 2, QTableWidgetItem(item.get('data_name', '')))
            self.data_asset_table.setItem(row, 3, QTableWidgetItem(item.get('data_owner', '')))
            self.data_asset_table.setItem(row, 4, QTableWidgetItem(item.get('location', '')))
            self.data_asset_table.setItem(row, 5, QTableWidgetItem(item.get('data_scale_count', '')))
            self.data_asset_table.setItem(row, 6, QTableWidgetItem(item.get('data_scale_capacity', '')))
            self.data_asset_table.setItem(row, 7, QTableWidgetItem(item.get('security_level', '')))
            self.data_asset_table.setItem(row, 8, QTableWidgetItem(item.get('importance_level', '')))

    def _populate_processing_scene_table(self, data):
        """填充数据处理活动场景表格"""
        self.data_asset_table.setColumnCount(10)
        self.data_asset_table.setHorizontalHeaderLabels([
            "序号", "场景编号", "业务条线", "业务活动", "主体",
            "环境", "处理活动", "流程描述", "业务信息", "数据集"
        ])
        for i, item in enumerate(data, 1):
            row = self.data_asset_table.rowCount()
            self.data_asset_table.insertRow(row)
            
            id_item = QTableWidgetItem(str(i))
            id_item.setData(Qt.ItemDataRole.UserRole, item.get('id'))
            self.data_asset_table.setItem(row, 0, id_item)
            
            self.data_asset_table.setItem(row, 1, QTableWidgetItem(item.get('scene_code', '')))
            self.data_asset_table.setItem(row, 2, QTableWidgetItem(item.get('business_line', '')))
            self.data_asset_table.setItem(row, 3, QTableWidgetItem(item.get('business_activity', '')))
            self.data_asset_table.setItem(row, 4, QTableWidgetItem(item.get('subject', '')))
            self.data_asset_table.setItem(row, 5, QTableWidgetItem(item.get('environment', '')))
            self.data_asset_table.setItem(row, 6, QTableWidgetItem(item.get('data_processing_activity', '')))
            self.data_asset_table.setItem(row, 7, QTableWidgetItem(item.get('business_flow_description', '')))
            self.data_asset_table.setItem(row, 8, QTableWidgetItem(item.get('business_info_name', '')))
            self.data_asset_table.setItem(row, 9, QTableWidgetItem(item.get('dataset_description', '')))

    def _populate_flow_table(self, data):
        """填充数据流向表格"""
        self.data_asset_table.setColumnCount(10)
        self.data_asset_table.setHorizontalHeaderLabels([
            "序号", "场景编号", "业务信息", "数据集", "数据来源",
            "数据去向", "数据结构", "交换协议", "交互接口", "交互类型"
        ])
        for i, item in enumerate(data, 1):
            row = self.data_asset_table.rowCount()
            self.data_asset_table.insertRow(row)
            
            id_item = QTableWidgetItem(str(i))
            id_item.setData(Qt.ItemDataRole.UserRole, item.get('id'))
            self.data_asset_table.setItem(row, 0, id_item)
            
            self.data_asset_table.setItem(row, 1, QTableWidgetItem(item.get('scene_code', '')))
            self.data_asset_table.setItem(row, 2, QTableWidgetItem(item.get('business_info_name', '')))
            self.data_asset_table.setItem(row, 3, QTableWidgetItem(item.get('dataset_description', '')))
            self.data_asset_table.setItem(row, 4, QTableWidgetItem(item.get('data_source', '')))
            self.data_asset_table.setItem(row, 5, QTableWidgetItem(item.get('data_destination', '')))
            self.data_asset_table.setItem(row, 6, QTableWidgetItem(item.get('data_structure', '')))
            self.data_asset_table.setItem(row, 7, QTableWidgetItem(item.get('exchange_protocol', '')))
            self.data_asset_table.setItem(row, 8, QTableWidgetItem(item.get('exchange_interface', '')))
            self.data_asset_table.setItem(row, 9, QTableWidgetItem(item.get('exchange_type', '')))

    def _populate_security_measures_table(self, data):
        """填充安全措施表格"""
        self.data_asset_table.setColumnCount(9)
        self.data_asset_table.setHorizontalHeaderLabels([
            "序号", "措施编号", "措施名称", "措施描述", "关联场景",
            "措施类型", "有效性", "已开展的测评/认证情况", "整改情况"
        ])
        for i, item in enumerate(data, 1):
            row = self.data_asset_table.rowCount()
            self.data_asset_table.insertRow(row)
            
            id_item = QTableWidgetItem(str(i))
            id_item.setData(Qt.ItemDataRole.UserRole, item.get('id'))
            self.data_asset_table.setItem(row, 0, id_item)
            
            self.data_asset_table.setItem(row, 1, QTableWidgetItem(item.get('measure_code', '')))
            self.data_asset_table.setItem(row, 2, QTableWidgetItem(item.get('measure_name', '')))
            self.data_asset_table.setItem(row, 3, QTableWidgetItem(item.get('measure_description', '')))
            self.data_asset_table.setItem(row, 4, QTableWidgetItem(item.get('related_scene', '')))
            self.data_asset_table.setItem(row, 5, QTableWidgetItem(item.get('measure_type', '')))
            self.data_asset_table.setItem(row, 6, QTableWidgetItem(item.get('measure_effectiveness', '')))
            self.data_asset_table.setItem(row, 7, QTableWidgetItem(item.get('evaluation_status', '')))
            self.data_asset_table.setItem(row, 8, QTableWidgetItem(item.get('rectification_status', '')))

    def _add_data_asset(self):
        """新增数据资产"""
        if not self.current_project_id:
            QMessageBox.warning(self, "提示", "请先选择项目")
            return

        asset_type = self.data_asset_type_combo.currentText()
        dialog = DataAssetDialog(asset_type, None, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            data = dialog.get_data()
            try:
                if asset_type == "结构化数据清单":
                    self.db.save_data_asset_structured(self.current_project_id, data)
                elif asset_type == "非结构化数据清单":
                    self.db.save_data_asset_unstructured(self.current_project_id, data)
                elif asset_type == "业务信息映射清单":
                    self.db.save_data_asset_business_mapping(self.current_project_id, data)
                elif asset_type == "数据赋值清单":
                    self.db.save_data_asset_assignment(self.current_project_id, data)
                elif asset_type == "数据处理活动场景清单":
                    self.db.save_data_asset_processing_scene(self.current_project_id, data)
                elif asset_type == "应用系统数据流向清单":
                    self.db.save_data_asset_flow(self.current_project_id, data)
                elif asset_type == "已有安全措施清单":
                    self.db.save_data_asset_security_measure(self.current_project_id, data)
                self._load_data_assets()
                QMessageBox.information(self, "成功", "数据资产添加成功")
            except Exception as e:
                QMessageBox.critical(self, "错误", f"添加失败：{e}")

    def _edit_data_asset(self):
        """编辑数据资产"""
        row = self.data_asset_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "提示", "请先选择要编辑的记录")
            return

        asset_type = self.data_asset_type_combo.currentText()
        item_id = int(self.data_asset_table.item(row, 0).data(Qt.ItemDataRole.UserRole))

        try:
            if asset_type == "结构化数据清单":
                data_list = self.db.get_data_asset_structured(self.current_project_id)
                data = next((d for d in data_list if d['id'] == item_id), None)
            elif asset_type == "非结构化数据清单":
                data_list = self.db.get_data_asset_unstructured(self.current_project_id)
                data = next((d for d in data_list if d['id'] == item_id), None)
            elif asset_type == "业务信息映射清单":
                data_list = self.db.get_data_asset_business_mapping(self.current_project_id)
                data = next((d for d in data_list if d['id'] == item_id), None)
            elif asset_type == "数据赋值清单":
                data_list = self.db.get_data_asset_assignment(self.current_project_id)
                data = next((d for d in data_list if d['id'] == item_id), None)
            elif asset_type == "数据处理活动场景清单":
                data_list = self.db.get_data_asset_processing_scene(self.current_project_id)
                data = next((d for d in data_list if d['id'] == item_id), None)
            elif asset_type == "应用系统数据流向清单":
                data_list = self.db.get_data_asset_flow(self.current_project_id)
                data = next((d for d in data_list if d['id'] == item_id), None)
            elif asset_type == "已有安全措施清单":
                data_list = self.db.get_data_asset_security_measures(self.current_project_id)
                data = next((d for d in data_list if d['id'] == item_id), None)
            else:
                data = None

            if data:
                dialog = DataAssetDialog(asset_type, data, self)
                if dialog.exec() == QDialog.DialogCode.Accepted:
                    updated_data = dialog.get_data()
                    if asset_type == "结构化数据清单":
                        self.db.update_data_asset_structured(item_id, updated_data)
                    elif asset_type == "非结构化数据清单":
                        self.db.update_data_asset_unstructured(item_id, updated_data)
                    elif asset_type == "业务信息映射清单":
                        self.db.update_data_asset_business_mapping(item_id, updated_data)
                    elif asset_type == "数据赋值清单":
                        self.db.update_data_asset_assignment(item_id, updated_data)
                    elif asset_type == "数据处理活动场景清单":
                        self.db.update_data_asset_processing_scene(item_id, updated_data)
                    elif asset_type == "应用系统数据流向清单":
                        self.db.update_data_asset_flow(item_id, updated_data)
                    elif asset_type == "已有安全措施清单":
                        self.db.update_data_asset_security_measure(item_id, updated_data)
                    self._load_data_assets()
                    QMessageBox.information(self, "成功", "数据资产更新成功")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"更新失败：{e}")

    def _delete_data_asset(self):
        """删除数据资产"""
        row = self.data_asset_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "提示", "请先选择要删除的记录")
            return

        reply = QMessageBox.question(
            self, "确认删除",
            "确定要删除选中的记录吗？此操作不可恢复。",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        asset_type = self.data_asset_type_combo.currentText()
        item_id = int(self.data_asset_table.item(row, 0).data(Qt.ItemDataRole.UserRole))

        try:
            if asset_type == "结构化数据清单":
                self.db.delete_data_asset_structured(item_id)
            elif asset_type == "非结构化数据清单":
                self.db.delete_data_asset_unstructured(item_id)
            elif asset_type == "业务信息映射清单":
                self.db.delete_data_asset_business_mapping(item_id)
            elif asset_type == "数据赋值清单":
                self.db.delete_data_asset_assignment(item_id)
            elif asset_type == "数据处理活动场景清单":
                self.db.delete_data_asset_processing_scene(item_id)
            elif asset_type == "应用系统数据流向清单":
                self.db.delete_data_asset_flow(item_id)
            elif asset_type == "已有安全措施清单":
                self.db.delete_data_asset_security_measure(item_id)
            self._load_data_assets()
            QMessageBox.information(self, "成功", "数据资产删除成功")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"删除失败：{e}")

    def _show_data_asset_context_menu(self, pos):
        """显示数据资产表格右键菜单"""
        menu = QMenu(self)
        
        copy_action = menu.addAction("复制")
        paste_action = menu.addAction("粘贴")
        select_all_action = menu.addAction("全选")
        menu.addSeparator()
        delete_action = menu.addAction("删除")
        
        action = menu.exec(self.data_asset_table.viewport().mapToGlobal(pos))
        
        if action == copy_action:
            self._copy_data_asset()
        elif action == paste_action:
            self._paste_data_asset()
        elif action == select_all_action:
            self.data_asset_table.selectAll()
        elif action == delete_action:
            self._delete_data_asset()

    def _copy_data_asset(self):
        """复制选中的数据资产"""
        selection = self.data_asset_table.selectedItems()
        if not selection:
            QMessageBox.warning(self, "提示", "请先选择要复制的单元格")
            return
        
        rows = set()
        cols = set()
        for item in selection:
            rows.add(item.row())
            cols.add(item.column())
        
        if not rows or not cols:
            return
        
        min_row = min(rows)
        min_col = min(cols)
        
        clipboard_data = []
        for row in sorted(rows):
            row_data = []
            for col in sorted(cols):
                item = self.data_asset_table.item(row, col)
                if item:
                    row_data.append(item.text())
                else:
                    row_data.append("")
            clipboard_data.append("\t".join(row_data))
        
        clipboard = QApplication.clipboard()
        clipboard.setText("\n".join(clipboard_data))
        
        QMessageBox.information(self, "成功", f"已复制 {len(rows)} 行数据")

    def _paste_data_asset(self):
        """粘贴数据到表格"""
        clipboard = QApplication.clipboard()
        text = clipboard.text()
        if not text:
            QMessageBox.warning(self, "提示", "剪贴板中没有数据")
            return
        
        current_row = self.data_asset_table.currentRow()
        if current_row < 0:
            current_row = 0
        
        lines = text.strip().split("\n")
        if not lines:
            return
        
        for i, line in enumerate(lines):
            row = current_row + i
            if row >= self.data_asset_table.rowCount():
                self.data_asset_table.insertRow(row)
            
            cells = line.split("\t")
            for j, cell_text in enumerate(cells):
                if j < self.data_asset_table.columnCount():
                    item = QTableWidgetItem(cell_text)
                    self.data_asset_table.setItem(row, j, item)
        
        QMessageBox.information(self, "成功", f"已粘贴 {len(lines)} 行数据")
