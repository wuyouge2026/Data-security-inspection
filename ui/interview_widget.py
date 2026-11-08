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
    QMenu, QApplication
)

from .interview_item_widget import InterviewItemWidget
from . import ui_styles as styles
from .data_asset_dialog import DataAssetDialog


class AssessmentItemsLoader(QThread):
    """后台加载评估项线程"""
    finished = pyqtSignal(list, list)  # items, results
    error = pyqtSignal(str)

    def __init__(self, db, project_id, major_category):
        super().__init__()
        self.db = db
        self.project_id = project_id
        self.major_category = major_category

    def run(self):
        try:
            # 使用不带锁的方法，后台线程独立访问数据库
            items = self.db.get_interview_items_unlocked(major_category=self.major_category)
            results = []
            if self.project_id:
                results = self.db.get_interview_results_unlocked(self.project_id, self.major_category)
            self.finished.emit(items, results)
        except Exception as e:
            self.error.emit(str(e))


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
            "background-color: #f5f5f5; border-bottom: 1px solid #ddd; padding: 10px 20px;"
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
        self.project_combo.setStyleSheet("font-size: 12px;")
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
            "background-color: #eef6ff; border: 1px solid #d6e9ff; border-radius: 6px; padding: 14px;"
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
        top_row.addStretch()
        assessment_layout.addLayout(top_row)

        self.status_label = QLabel("请先在基础信息配置中选择项目")
        self.status_label.setStyleSheet("font-size: 12px; color: #666;")
        assessment_layout.addWidget(self.status_label)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(styles.SCROLL_STYLE)

        self.assessment_container = QWidget()
        self.assessment_container_layout = QVBoxLayout()
        self.assessment_container_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.assessment_container.setLayout(self.assessment_container_layout)
        scroll.setWidget(self.assessment_container)
        assessment_layout.addWidget(scroll)

        # 数据资产调研选项卡（放在访谈评估前面）
        data_asset_tab = self._create_data_asset_tab()
        self.tab_widget.addTab(data_asset_tab, "数据资产调研")

        self.tab_widget.addTab(assessment_tab, "访谈评估")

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
            self.project_combo.addItem("-- 请在基础信息配置中选择项目 --", None)
            self.assessment_project_combo.addItem("-- 请在基础信息配置中选择项目 --", None)
            if hasattr(self, 'data_asset_project_combo'):
                self.data_asset_project_combo.addItem("-- 请在基础信息配置中选择项目 --", None)

            for project in projects:
                label = f"{project['name']} ({project['organization'] or '未填写'})"
                self.project_combo.addItem(label, project['id'])
                self.assessment_project_combo.addItem(label, project['id'])
                if hasattr(self, 'data_asset_project_combo'):
                    self.data_asset_project_combo.addItem(label, project['id'])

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
        else:
            self.status_label.setText("请先在基础信息配置中选择项目")

    def _on_category_changed(self, index):
        self._clear_assessment_items()
        if self.current_project_id:
            self._load_assessment_items_async()

    def _on_tab_changed(self, index):
        """选项卡切换处理"""
        # 如果切换到数据资产调研选项卡（索引 1），且已选择项目，则加载数据
        if index == 1 and self.current_project_id:
            self._load_data_assets()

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

        # 如果有正在加载的线程，先取消
        if self._loader and self._loader.isRunning():
            self._loader.terminate()
            self._loader.wait()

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
            empty_label.setStyleSheet("color: #666; padding: 12px;")
            self.assessment_container_layout.addWidget(empty_label)
            return

        # 构建 item_id -> result 映射
        results_map = {result['item_id']: result for result in results}

        user_id = None
        if self.current_user:
            user_id = getattr(self.current_user, 'id', None)
            if user_id is None and isinstance(self.current_user, dict):
                user_id = self.current_user.get('id')

        # 分批渲染，避免一次性创建大量UI组件导致卡顿
        # 每批 20 个，用 QTimer 分批添加到布局
        self._batch_render_items(items, results_map, user_id)

    def _batch_render_items(self, items, results_map, user_id, batch_size=20, delay_ms=5):
        """分批渲染评估项，每批之间让UI有喘息机会"""
        from PyQt6.QtCore import QTimer

        self._pending_items = items
        self._pending_results = results_map
        self._pending_user_id = user_id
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
                    self.db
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
        self.data_asset_table.setColumnCount(7)
        self.data_asset_table.setHorizontalHeaderLabels([
            "序号", "措施编号", "措施名称", "措施描述", "关联场景",
            "措施类型", "有效性"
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
