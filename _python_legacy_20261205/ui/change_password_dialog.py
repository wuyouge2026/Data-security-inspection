# -*- coding: utf-8 -*-
"""
单机版数据安全风险评估软件 - 修改密码对话框（P2 用户管理闭环）

- 普通模式：登录用户自助修改密码（菜单"系统(S) → 修改密码"）
- 强制模式（must_change=True）：默认/存量密码用户首次登录时强制改密，
  不提供取消途径，未完成改密无法关闭对话框
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QFormLayout, QLabel, QLineEdit,
    QPushButton, QMessageBox, QHBoxLayout
)
from PyQt6.QtCore import Qt
from . import ui_styles as styles


class ChangePasswordDialog(QDialog):
    """修改密码对话框"""

    def __init__(self, db_manager, current_user, must_change=False, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.current_user = current_user
        self.must_change = must_change
        self.success = False

        self.setWindowTitle("修改密码（强制）" if must_change else "修改密码")
        self.setMinimumWidth(400)
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)

        if self.must_change:
            tip = QLabel("当前账户使用默认/存量密码，首次登录必须修改密码后才能使用系统。")
            tip.setWordWrap(True)
            tip.setStyleSheet(
                f"color: {styles.COLORS['warning_hover']}; font-weight: bold;"
            )
            layout.addWidget(tip)

        username = getattr(self.current_user, 'username', '') or ''
        layout.addWidget(QLabel(f"账户：{username}"))

        form = QFormLayout()
        self.old_edit = QLineEdit()
        self.old_edit.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("原密码:", self.old_edit)

        self.new_edit = QLineEdit()
        self.new_edit.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("新密码:", self.new_edit)

        self.confirm_edit = QLineEdit()
        self.confirm_edit.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("确认新密码:", self.confirm_edit)
        layout.addLayout(form)

        hint = QLabel("要求：长度不少于8位，需包含大写字母、小写字母、数字和特殊字符。")
        hint.setWordWrap(True)
        hint.setStyleSheet("color: gray;")
        layout.addWidget(hint)

        buttons = QHBoxLayout()
        buttons.addStretch()
        self.ok_btn = QPushButton("确认修改")
        self.ok_btn.clicked.connect(self._on_submit)
        buttons.addWidget(self.ok_btn)
        layout.addLayout(buttons)

    def keyPressEvent(self, event):
        """强制改密模式下禁止 ESC 关闭"""
        if self.must_change and event.key() == Qt.Key.Key_Escape:
            return
        super().keyPressEvent(event)

    def closeEvent(self, event):
        """强制改密模式下未完成改密不允许关闭"""
        if self.must_change and not self.success:
            QMessageBox.warning(self, "提示", "首次登录必须修改密码。")
            event.ignore()
            return
        event.accept()

    def _on_submit(self):
        old_pwd = self.old_edit.text()
        new_pwd = self.new_edit.text()
        confirm = self.confirm_edit.text()

        if not old_pwd or not new_pwd or not confirm:
            QMessageBox.warning(self, "提示", "请填写完整。")
            return
        if new_pwd != confirm:
            QMessageBox.warning(self, "提示", "两次输入的新密码不一致。")
            return

        user_id = getattr(self.current_user, 'id', None)
        if not user_id:
            QMessageBox.critical(self, "错误", "无法识别当前用户。")
            return

        try:
            ok, msg = self.db.change_password(user_id, old_pwd, new_pwd)
        except Exception as e:
            QMessageBox.critical(self, "错误", f"修改密码失败: {e}")
            return

        if not ok:
            QMessageBox.warning(self, "修改失败", msg)
            return

        # 改密行为写入审计日志（失败不影响结果）
        try:
            self.db.log_operation(user_id, 'update', 'system', '修改登录密码', 'success')
        except Exception:
            pass

        self.success = True
        QMessageBox.information(self, "成功", "密码修改成功！")
        self.accept()
