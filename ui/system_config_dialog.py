"""
单机版数据安全风险评估软件 - 系统配置对话框（统一样式版）
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QTabWidget, QWidget, QSpinBox, QDoubleSpinBox,
    QMessageBox, QFormLayout, QScrollArea
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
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
        title.setFont(QFont("Arial", 12, QFont.Weight.Bold))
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
        note.setStyleSheet("color: gray;")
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
        title.setFont(QFont("Arial", 12, QFont.Weight.Bold))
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
        title.setFont(QFont("Arial", 12, QFont.Weight.Bold))
        layout.addWidget(title)

        # 当前状态
        encryption_status = QLabel("当前状态: 数据库已启用AES-256加密")
        encryption_status.setStyleSheet("color: green; font-weight: bold; padding: 10px;")
        layout.addWidget(encryption_status)

        # 加密密钥设置
        key_layout = QHBoxLayout()
        key_label = QLabel("加密密钥:")
        self.encryption_key_edit = QLineEdit()
        self.encryption_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.encryption_key_edit.setPlaceholderText("输入新的加密密钥（留空则不修改）")
        key_layout.addWidget(key_label)
        key_layout.addWidget(self.encryption_key_edit)
        layout.addLayout(key_layout)

        # 说明
        note = QLabel("""
        <p><b>注意事项:</b></p>
        <ul>
            <li>修改加密密钥需要重新加密整个数据库</li>
            <li>密钥长度建议不少于16位字符</li>
            <li>请妥善保管加密密钥，遗忘后将无法恢复数据</li>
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

            self.db._close_conn(conn)
        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            print(f"加载配置失败: {e}")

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
            ]

            for config_key, config_value in configs:
                cursor.execute('''
                    INSERT OR REPLACE INTO system_config (config_key, config_value, description)
                    VALUES (?, ?, CURRENT_TIMESTAMP)
                ''', (config_key, config_value))

            # 保存加密密钥（如果修改了）
            new_key = self.encryption_key_edit.text().strip()
            if new_key:
                # TODO: 实现密钥更新和数据库重新加密
                QMessageBox.information(self, "提示", "密钥更新功能将在后续版本实现")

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
