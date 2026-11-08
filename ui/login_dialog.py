# -*- coding: utf-8 -*-
"""
单机版数据安全风险评估软件 - 登录对话框（优化版）
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QMessageBox, QFrame, QWidget, QGraphicsDropShadowEffect
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont, QColor
from . import ui_styles as styles


class LoginDialog(QDialog):
    """登录对话框"""

    def __init__(self, db_manager, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.logged_user = None

        # 设置窗口属性
        self.setWindowTitle("用户登录 - 数据安全风险评估系统")
        self.setFixedSize(600, 650)
        self.setModal(True)
        self._init_ui()

    def _init_ui(self):
        """初始化用户界面"""
        main_layout = QVBoxLayout()
        main_layout.setSpacing(0)
        main_layout.setContentsMargins(0, 0, 0, 0)
        
        # 主容器（带圆角和阴影）
        container = QWidget()
        container.setFixedSize(600, 650)
        container.setStyleSheet(f"""
            background-color: {styles.COLORS['white']};
            border-radius: 20px;
        """)
        
        # 添加阴影效果
        shadow = QGraphicsDropShadowEffect()
        shadow.setBlurRadius(50)
        shadow.setXOffset(0)
        shadow.setYOffset(10)
        shadow.setColor(QColor(0, 0, 0, 100))
        container.setGraphicsEffect(shadow)
        
        container_layout = QVBoxLayout()
        container_layout.setSpacing(0)
        container_layout.setContentsMargins(0, 0, 0, 0)
        
        # 顶部渐变区域
        header = QWidget()
        header.setFixedHeight(220)
        header.setStyleSheet(f"""
            background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                stop:0 #2c3e50, stop:0.5 #3498db, stop:1 #2980b9);
            border-top-left-radius: 20px;
            border-top-right-radius: 20px;
        """)
        header_layout = QVBoxLayout(header)
        header_layout.setContentsMargins(40, 40, 40, 40)
        header_layout.setAlignment(Qt.AlignmentFlag.AlignBottom)
        
        # Logo/图标区域
        logo_label = QLabel("🔒")
        logo_label.setFont(QFont("Segoe UI Emoji", 60))
        logo_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo_label.setStyleSheet("color: white; padding: 20px;")
        header_layout.addWidget(logo_label)
        
        # 系统标题
        title = QLabel("数据安全风险评估系统")
        title.setFont(QFont("Microsoft YaHei", 26, QFont.Weight.Bold))
        title.setStyleSheet("color: white; padding: 10px;")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        header_layout.addWidget(title)
        
        # 英文副标题
        subtitle = QLabel("Data Security Risk Assessment System")
        subtitle.setFont(QFont("Arial", 12))
        subtitle.setStyleSheet("color: rgba(255,255,255,0.85); padding: 5px;")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        header_layout.addWidget(subtitle)
        
        container_layout.addWidget(header)
        
        # 表单区域
        form_widget = QWidget()
        form_widget.setStyleSheet(f"""
            background-color: {styles.COLORS['white']};
            padding: 50px 60px;
        """)
        form_layout = QVBoxLayout(form_widget)
        form_layout.setSpacing(28)
        
        # 欢迎标题
        login_title = QLabel("欢迎登录")
        login_title.setFont(QFont("Microsoft YaHei", 18, QFont.Weight.Bold))
        login_title.setStyleSheet(f"""
            color: {styles.COLORS['text_primary']};
            padding: 10px 0 20px 0;
            border-bottom: 3px solid {styles.COLORS['primary']};
        """)
        form_layout.addWidget(login_title)
        
        # 用户名输入框
        username_label = QLabel("用户名")
        username_label.setStyleSheet(f"""
            color: {styles.COLORS['text_secondary']};
            font-size: 14px;
            font-weight: bold;
            padding: 8px 0;
        """)
        form_layout.addWidget(username_label)
        
        self.username_edit = QLineEdit()
        self.username_edit.setPlaceholderText("请输入用户名")
        self.username_edit.setMinimumHeight(50)
        self.username_edit.setFont(QFont("Microsoft YaHei", 12))
        self.username_edit.setStyleSheet(f"""
            QLineEdit {{
                border: 2px solid {styles.COLORS['gray_light']};
                border-radius: 10px;
                padding: 0 20px;
                background-color: white;
                font-size: 13px;
            }}
            QLineEdit:focus {{
                border: 2px solid {styles.COLORS['primary']};
                background-color: #f8f9fa;
            }}
            QLineEdit:hover {{
                border: 2px solid #3498db;
            }}
        """)
        form_layout.addWidget(self.username_edit)
        
        # 密码输入框
        password_label = QLabel("密码")
        password_label.setStyleSheet(f"""
            color: {styles.COLORS['text_secondary']};
            font-size: 14px;
            font-weight: bold;
            padding: 8px 0;
        """)
        form_layout.addWidget(password_label)
        
        self.password_edit = QLineEdit()
        self.password_edit.setPlaceholderText("请输入密码")
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setMinimumHeight(50)
        self.password_edit.setFont(QFont("Microsoft YaHei", 12))
        self.password_edit.setStyleSheet(f"""
            QLineEdit {{
                border: 2px solid {styles.COLORS['gray_light']};
                border-radius: 10px;
                padding: 0 20px;
                background-color: white;
                font-size: 13px;
            }}
            QLineEdit:focus {{
                border: 2px solid {styles.COLORS['primary']};
                background-color: #f8f9fa;
            }}
            QLineEdit:hover {{
                border: 2px solid #3498db;
            }}
        """)
        form_layout.addWidget(self.password_edit)
        
        # 登录按钮
        login_btn = QPushButton("登 录")
        login_btn.setMinimumHeight(55)
        login_btn.setFont(QFont("Microsoft YaHei", 14, QFont.Weight.Bold))
        login_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        login_btn.setStyleSheet(f"""
            QPushButton {{
                background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                    stop:0 {styles.COLORS['primary']}, stop:1 #3498db);
                color: {styles.COLORS['white']};
                border: none;
                border-radius: 10px;
                padding: 15px 30px;
                font-weight: bold;
                letter-spacing: 2px;
            }}
            QPushButton:hover {{
                background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                    stop:0 #3498db, stop:1 {styles.COLORS['primary']});
                border: 2px solid white;
            }}
            QPushButton:pressed {{
                background: {styles.COLORS['primary']};
            }}
        """)
        login_btn.clicked.connect(self._on_login_clicked)
        form_layout.addWidget(login_btn)
        
        # 取消按钮
        cancel_btn = QPushButton("关 闭")
        cancel_btn.setMinimumHeight(48)
        cancel_btn.setFont(QFont("Microsoft YaHei", 12))
        cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        cancel_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {styles.COLORS['gray_light']};
                color: {styles.COLORS['text_primary']};
                border: 2px solid {styles.COLORS['gray']};
                border-radius: 10px;
                padding: 12px 30px;
            }}
            QPushButton:hover {{
                background-color: {styles.COLORS['gray']};
                color: white;
            }}
        """)
        cancel_btn.clicked.connect(self.reject)
        form_layout.addWidget(cancel_btn)
        
        # 提示信息卡片
        hint_frame = QFrame()
        hint_frame.setStyleSheet(f"""
            background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                stop:0 #ecf0f1, stop:1 #bdc3c7);
            border-radius: 12px;
            border-left: 5px solid {styles.COLORS['primary']};
        """)
        hint_layout = QVBoxLayout(hint_frame)
        hint_layout.setContentsMargins(25, 18, 25, 18)
        
        hint_title = QLabel("💡 登录提示")
        hint_title.setStyleSheet("""
            color: #2c3e50;
            font-size: 14px;
            font-weight: bold;
            padding-bottom: 10px;
        """)
        hint_layout.addWidget(hint_title)
        
        hint = QLabel("默认管理员账号：admin / admin123\n\n首次登录建议修改默认密码")
        hint.setStyleSheet("""
            color: #555555;
            font-size: 13px;
            line-height: 1.6;
            padding: 5px 0;
        """)
        hint.setWordWrap(True)
        hint_layout.addWidget(hint)
        
        form_layout.addWidget(hint_frame)
        
        container_layout.addWidget(form_widget)
        container.setLayout(container_layout)
        
        # 将容器添加到主布局
        main_layout.addWidget(container, alignment=Qt.AlignmentFlag.AlignCenter)
        
        self.setLayout(main_layout)
        
        # 设置焦点
        self.username_edit.setFocus()

    def _on_login_clicked(self):
        """登录按钮点击事件"""
        username = self.username_edit.text().strip()
        password = self.password_edit.text()

        if not username:
            QMessageBox.warning(self, "提示", "请输入用户名")
            self.username_edit.setFocus()
            return

        if not password:
            QMessageBox.warning(self, "提示", "请输入密码")
            self.password_edit.setFocus()
            return

        # 验证用户
        user = self._authenticate_user(username, password)

        if user:
            self.logged_user = user
            self.accept()
        else:
            QMessageBox.warning(self, "登录失败", "用户名或密码错误")
            self.password_edit.clear()
            self.password_edit.setFocus()

    def _authenticate_user(self, username: str, password: str):
        """验证用户"""
        from models import User
        from utils import PasswordUtil

        conn = self.db._get_connection()
        cursor = conn.cursor()

        try:
            cursor.execute('''
                SELECT id, username, password_hash, role, created_at, last_login,
                       is_active, must_change_password
                FROM users
                WHERE username = ? AND is_active = 1
            ''', (username,))

            row = cursor.fetchone()

            if not row:
                self.db._close_conn(conn)
                return None

            stored_hash = row['password_hash']
            if not PasswordUtil.verify_password(password, stored_hash):
                self.db._close_conn(conn)
                return None

            user_id = row['id']
            user_obj = User(
                id=user_id,
                username=row['username'],
                role=row['role'],
                created_at=row['created_at'],
                last_login=row['last_login'],
                is_active=row['is_active'],
                must_change_password=bool(row['must_change_password'])
            )

            # 更新最后登录时间（使用当前连接，避免游标问题）
            cursor.execute('''
                UPDATE users SET last_login = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (user_id,))

            # 记录登录日志（在关闭当前连接之前完成）
            try:
                cursor.execute('''
                    INSERT INTO operation_logs
                    (user_id, operation_type, operation_module, operation_content, operation_result)
                    VALUES (?, ?, ?, ?, ?)
                ''', (user_id, 'login', 'system', '用户登录', 'success'))
            except Exception:
                pass  # 日志记录失败不影响登录

            self.db._close_conn(conn)
            return user_obj
        except Exception as e:
            try:
                self.db._close_conn(conn)
            except Exception:
                pass
            raise e

    def get_logged_user(self):
        """获取已登录的用户对象"""
        return self.logged_user

    def keyPressEvent(self, event):
        """按键事件处理"""
        if event.key() == Qt.Key.Key_Return or event.key() == Qt.Key.Key_Enter:
            self._on_login_clicked()
        elif event.key() == Qt.Key.Key_Escape:
            self.reject()
        else:
            super().keyPressEvent(event)
