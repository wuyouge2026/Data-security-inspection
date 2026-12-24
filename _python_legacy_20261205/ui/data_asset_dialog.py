# -*- coding: utf-8 -*-
"""
数据资产调研表单对话框组件
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QTextEdit, QComboBox, QDialogButtonBox, QFormLayout,
    QMessageBox, QScrollArea, QWidget
)
from PyQt6.QtCore import Qt

from . import ui_styles as styles


class DataAssetDialog(QDialog):
    """数据资产调研表单对话框"""

    def __init__(self, asset_type: str, data: dict = None, parent=None):
        super().__init__(parent)
        self.asset_type = asset_type
        self.data = data or {}
        self.fields = {}
        self._init_ui()
        self._load_data()

    def _init_ui(self):
        """初始化 UI"""
        self.setWindowTitle(f"{self.asset_type} - {'编辑' if self.data else '新增'}")
        self.setMinimumWidth(600)
        self.setMinimumHeight(500)

        layout = QVBoxLayout()
        layout.setSpacing(15)
        layout.setContentsMargins(20, 20, 20, 20)

        # 标题
        title = QLabel(f"{self.asset_type}")
        title.setStyleSheet(
            f"font-size: 16px; font-weight: bold; color: {styles.COLORS['text_primary']};"
        )
        layout.addWidget(title)

        # 滚动区域
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(styles.SCROLL_STYLE)

        container = QWidget()
        form_layout = QFormLayout()
        form_layout.setSpacing(12)
        form_layout.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)

        # 根据调研类型创建不同的表单字段
        self._create_form_fields(form_layout)

        container.setLayout(form_layout)
        scroll.setWidget(container)
        layout.addWidget(scroll)

        # 按钮
        button_box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        button_box.accepted.connect(self._on_accept)
        button_box.rejected.connect(self.reject)
        layout.addWidget(button_box)

        self.setLayout(layout)

    def _create_form_fields(self, form_layout: QFormLayout):
        """根据调研类型创建表单字段"""
        if self.asset_type == "结构化数据清单":
            self._create_structured_fields(form_layout)
        elif self.asset_type == "非结构化数据清单":
            self._create_unstructured_fields(form_layout)
        elif self.asset_type == "业务信息映射清单":
            self._create_business_mapping_fields(form_layout)
        elif self.asset_type == "数据赋值清单":
            self._create_assignment_fields(form_layout)
        elif self.asset_type == "数据处理活动场景清单":
            self._create_processing_scene_fields(form_layout)
        elif self.asset_type == "应用系统数据流向清单":
            self._create_flow_fields(form_layout)
        elif self.asset_type == "已有安全措施清单":
            self._create_security_measures_fields(form_layout)

    def _create_structured_fields(self, form_layout: QFormLayout):
        """创建结构化数据清单字段"""
        self.fields['app_system'] = self._create_text_field("应用系统")
        form_layout.addRow("应用系统", self.fields['app_system'])

        self.fields['database_name'] = self._create_text_field("数据库名称")
        form_layout.addRow("数据库名称", self.fields['database_name'])

        self.fields['table_name'] = self._create_text_field("数据表名称")
        form_layout.addRow("数据表名称", self.fields['table_name'])

        self.fields['field_name'] = self._create_text_field("字段名称")
        form_layout.addRow("字段名称", self.fields['field_name'])

        self.fields['field_description'] = self._create_text_field("字段说明", multiline=True)
        form_layout.addRow("字段说明", self.fields['field_description'])

        self.fields['data_volume'] = self._create_text_field("数据量级")
        form_layout.addRow("数据量级", self.fields['data_volume'])

        self.fields['data_owner'] = self._create_text_field("数据所有方")
        form_layout.addRow("数据所有方", self.fields['data_owner'])

        self.fields['data_user'] = self._create_text_field("数据使用方")
        form_layout.addRow("数据使用方", self.fields['data_user'])

        self.fields['data_manager'] = self._create_text_field("数据管理方")
        form_layout.addRow("数据管理方", self.fields['data_manager'])

    def _create_unstructured_fields(self, form_layout: QFormLayout):
        """创建非结构化数据清单字段"""
        self.fields['file_path'] = self._create_text_field("文件路径")
        form_layout.addRow("文件路径", self.fields['file_path'])

        self.fields['file_name'] = self._create_text_field("文件名称", required=True)
        form_layout.addRow("文件名称", self.fields['file_name'])

        self.fields['file_description'] = self._create_text_field("内容描述", multiline=True)
        form_layout.addRow("内容描述", self.fields['file_description'])

        self.fields['file_format'] = self._create_text_field("文件格式")
        form_layout.addRow("文件格式", self.fields['file_format'])

        self.fields['file_volume'] = self._create_text_field("数据量级")
        form_layout.addRow("数据量级", self.fields['file_volume'])

        self.fields['file_owner'] = self._create_text_field("所有方")
        form_layout.addRow("所有方", self.fields['file_owner'])

        self.fields['file_user'] = self._create_text_field("使用方")
        form_layout.addRow("使用方", self.fields['file_user'])

        self.fields['file_manager'] = self._create_text_field("管理方")
        form_layout.addRow("管理方", self.fields['file_manager'])

    def _create_business_mapping_fields(self, form_layout: QFormLayout):
        """创建业务信息映射清单字段"""
        self.fields['business_category'] = self._create_text_field("业务分类")
        form_layout.addRow("业务分类", self.fields['business_category'])

        self.fields['business_line'] = self._create_text_field("业务条线")
        form_layout.addRow("业务条线", self.fields['business_line'])

        self.fields['business_activity'] = self._create_text_field("业务活动名称")
        form_layout.addRow("业务活动名称", self.fields['business_activity'])

        self.fields['business_info_name'] = self._create_text_field("业务信息名称")
        form_layout.addRow("业务信息名称", self.fields['business_info_name'])

        self.fields['structured_mapping'] = self._create_text_field("结构化映射")
        form_layout.addRow("结构化映射", self.fields['structured_mapping'])

        self.fields['unstructured_mapping'] = self._create_text_field("非结构化映射")
        form_layout.addRow("非结构化映射", self.fields['unstructured_mapping'])

        self.fields['data_item_description'] = self._create_text_field("数据项描述", multiline=True)
        form_layout.addRow("数据项描述", self.fields['data_item_description'])

    def _create_assignment_fields(self, form_layout: QFormLayout):
        """创建数据赋值清单字段"""
        self.fields['data_code'] = self._create_text_field("数据编号")
        form_layout.addRow("数据编号", self.fields['data_code'])

        self.fields['data_name'] = self._create_text_field("数据名称", required=True)
        form_layout.addRow("数据名称", self.fields['data_name'])

        self.fields['data_owner'] = self._create_text_field("所有方")
        form_layout.addRow("所有方", self.fields['data_owner'])

        self.fields['location'] = self._create_text_field("所在位置")
        form_layout.addRow("所在位置", self.fields['location'])

        self.fields['data_scale_count'] = self._create_text_field("规模 (数量)")
        form_layout.addRow("规模 (数量)", self.fields['data_scale_count'])

        self.fields['data_scale_capacity'] = self._create_text_field("规模 (容量)")
        form_layout.addRow("规模 (容量)", self.fields['data_scale_capacity'])

        self.fields['security_level'] = QComboBox()
        self.fields['security_level'].addItems(["", "高", "中", "低"])
        form_layout.addRow("安全等级", self.fields['security_level'])

        self.fields['importance_level'] = QComboBox()
        self.fields['importance_level'].addItems(["", "高", "中", "低"])
        form_layout.addRow("重要程度", self.fields['importance_level'])

    def _create_processing_scene_fields(self, form_layout: QFormLayout):
        """创建数据处理活动场景清单字段"""
        self.fields['scene_code'] = self._create_text_field("场景编号")
        form_layout.addRow("场景编号", self.fields['scene_code'])

        self.fields['business_line'] = self._create_text_field("业务条线")
        form_layout.addRow("业务条线", self.fields['business_line'])

        self.fields['business_activity'] = self._create_text_field("业务活动")
        form_layout.addRow("业务活动", self.fields['business_activity'])

        self.fields['subject'] = self._create_text_field("主体")
        form_layout.addRow("主体", self.fields['subject'])

        self.fields['environment'] = self._create_text_field("环境")
        form_layout.addRow("环境", self.fields['environment'])

        self.fields['data_processing_activity'] = self._create_text_field("处理活动")
        form_layout.addRow("处理活动", self.fields['data_processing_activity'])

        self.fields['business_flow_description'] = self._create_text_field("流程描述", multiline=True)
        form_layout.addRow("流程描述", self.fields['business_flow_description'])

        self.fields['business_info_name'] = self._create_text_field("业务信息名称")
        form_layout.addRow("业务信息名称", self.fields['business_info_name'])

        self.fields['dataset_description'] = self._create_text_field("数据集描述", multiline=True)
        form_layout.addRow("数据集描述", self.fields['dataset_description'])

        self.fields['involved_systems'] = self._create_text_field("涉及系统")
        form_layout.addRow("涉及系统", self.fields['involved_systems'])

        self.fields['lifecycle_description'] = self._create_text_field("生命周期描述", multiline=True)
        form_layout.addRow("生命周期描述", self.fields['lifecycle_description'])

    def _create_flow_fields(self, form_layout: QFormLayout):
        """创建应用系统数据流向清单字段"""
        self.fields['scene_code'] = self._create_text_field("场景编号")
        form_layout.addRow("场景编号", self.fields['scene_code'])

        self.fields['business_info_name'] = self._create_text_field("业务信息名称")
        form_layout.addRow("业务信息名称", self.fields['business_info_name'])

        self.fields['dataset_description'] = self._create_text_field("数据集描述", multiline=True)
        form_layout.addRow("数据集描述", self.fields['dataset_description'])

        self.fields['data_source'] = self._create_text_field("数据来源")
        form_layout.addRow("数据来源", self.fields['data_source'])

        self.fields['data_destination'] = self._create_text_field("数据去向")
        form_layout.addRow("数据去向", self.fields['data_destination'])

        self.fields['data_structure'] = self._create_text_field("数据结构")
        form_layout.addRow("数据结构", self.fields['data_structure'])

        self.fields['exchange_protocol'] = self._create_text_field("交换协议")
        form_layout.addRow("交换协议", self.fields['exchange_protocol'])

        self.fields['exchange_interface'] = self._create_text_field("交互接口")
        form_layout.addRow("交互接口", self.fields['exchange_interface'])

        self.fields['exchange_type'] = self._create_text_field("交互类型")
        form_layout.addRow("交互类型", self.fields['exchange_type'])

    def _create_security_measures_fields(self, form_layout: QFormLayout):
        """创建已有安全措施清单字段"""
        self.fields['measure_code'] = self._create_text_field("措施编号")
        form_layout.addRow("措施编号", self.fields['measure_code'])

        self.fields['measure_name'] = self._create_text_field("措施名称", required=True)
        form_layout.addRow("措施名称", self.fields['measure_name'])

        self.fields['measure_description'] = self._create_text_field("措施描述", multiline=True)
        form_layout.addRow("措施描述", self.fields['measure_description'])

        self.fields['related_scene'] = self._create_text_field("关联场景")
        form_layout.addRow("关联场景", self.fields['related_scene'])

        self.fields['measure_type'] = self._create_text_field("措施类型")
        form_layout.addRow("措施类型", self.fields['measure_type'])

        self.fields['measure_effectiveness'] = self._create_text_field("有效性")
        form_layout.addRow("有效性", self.fields['measure_effectiveness'])

        self.fields['evaluation_status'] = self._create_text_field(
            "已开展的测评/认证情况，如等保测评、密评、合规审计及结论", multiline=True
        )
        form_layout.addRow("已开展的测评/认证情况", self.fields['evaluation_status'])

        self.fields['rectification_status'] = self._create_text_field(
            "发现问题的整改情况", multiline=True
        )
        form_layout.addRow("整改情况", self.fields['rectification_status'])

    def _create_text_field(self, placeholder: str, required: bool = False, multiline: bool = False) -> QLineEdit | QTextEdit:
        """创建文本输入字段
        
        Args:
            placeholder: 占位符文本
            required: 是否必填
            multiline: 是否多行输入
            
        Returns:
            QLineEdit 或 QTextEdit
        """
        if multiline:
            field = QTextEdit()
            field.setPlaceholderText(placeholder + (" *" if required else ""))
            field.setStyleSheet(styles.TEXT_EDIT_STYLE)
            field.setMinimumHeight(80)
            if required:
                field.setProperty("required", True)
            return field
        else:
            field = QLineEdit()
            field.setPlaceholderText(placeholder + (" *" if required else ""))
            field.setStyleSheet(styles.LINE_EDIT_STYLE)
            if required:
                field.setProperty("required", True)
            return field

    def _load_data(self):
        """加载数据到表单"""
        if not self.data:
            return

        for field_name, widget in self.fields.items():
            value = self.data.get(field_name, "")
            if value is None:
                value = ""
            if isinstance(widget, QLineEdit):
                widget.setText(str(value))
            elif isinstance(widget, QComboBox):
                index = widget.findText(str(value))
                if index >= 0:
                    widget.setCurrentIndex(index)
            elif isinstance(widget, QTextEdit):
                widget.setPlainText(str(value))

    def _on_accept(self):
        """确认按钮处理"""
        # 验证必填字段
        for field_name, widget in self.fields.items():
            if getattr(widget, 'property', lambda x: None)("required"):
                if isinstance(widget, QLineEdit) and not widget.text().strip():
                    QMessageBox.warning(
                        self, "提示",
                        f"请填写必填字段：{widget.placeholderText().replace(' *', '')}"
                    )
                    return

        self.accept()

    def get_data(self) -> dict:
        """获取表单数据"""
        data = {}
        for field_name, widget in self.fields.items():
            if isinstance(widget, QLineEdit):
                data[field_name] = widget.text().strip()
            elif isinstance(widget, QComboBox):
                data[field_name] = widget.currentText()
            elif isinstance(widget, QTextEdit):
                data[field_name] = widget.toPlainText().strip()
        return data
