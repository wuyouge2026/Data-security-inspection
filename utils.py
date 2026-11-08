"""
单机版数据安全风险评估软件 - 工具类
"""

import os
import json
import atexit
import tempfile
from datetime import datetime
from typing import Optional
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util.Padding import pad, unpad
import base64
import bcrypt
import matplotlib.pyplot as plt
import matplotlib.font_manager as fm
from io import BytesIO


class PasswordUtil:
    """密码工具类"""

    @staticmethod
    def hash_password(password: str) -> str:
        """密码哈希(使用bcrypt)

        Args:
            password: 原始密码

        Returns:
            哈希后的密码
        """
        salt = bcrypt.gensalt()
        hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
        return hashed.decode('utf-8')

    @staticmethod
    def verify_password(password: str, hashed_password: str) -> bool:
        """验证密码

        Args:
            password: 原始密码
            hashed_password: 哈希后的密码

        Returns:
            是否匹配
        """
        return bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8'))

    @staticmethod
    def validate_password(password: str) -> tuple:
        """验证密码复杂度

        Args:
            password: 待验证的密码

        Returns:
            (是否有效, 错误信息)
        """
        if len(password) < 8:
            return False, "密码长度不能少于8位"

        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?`~' for c in password)

        if not (has_upper and has_lower):
            return False, "密码必须包含大小写字母"

        if not has_digit:
            return False, "密码必须包含数字"

        if not has_special:
            return False, "密码必须包含特殊字符"

        return True, ""

    @staticmethod
    def is_strong_password(password: str) -> bool:
        """检查密码是否为强密码

        Args:
            password: 待检查的密码

        Returns:
            是否为强密码
        """
        is_valid, _ = PasswordUtil.validate_password(password)
        return is_valid


class EncryptionUtil:
    """加密工具类"""

    @staticmethod
    def generate_key(password: str, salt: bytes = None) -> bytes:
        """从密码生成加密密钥

        Args:
            password: 密码
            salt: 盐值

        Returns:
            加密密钥
        """
        if salt is None:
            salt = b'DSRA_SALT_VALUE'
        key = PBKDF2(password, salt, dkLen=32, count=100000)
        return key

    @staticmethod
    def encrypt_data(data: str, key: bytes) -> str:
        """AES-256加密

        Args:
            data: 待加密数据
            key: 加密密钥

        Returns:
            Base64编码的密文
        """
        cipher = AES.new(key, AES.MODE_CBC)
        ct_bytes = cipher.encrypt(pad(data.encode(), AES.block_size))
        iv = cipher.iv
        return base64.b64encode(iv + ct_bytes).decode('utf-8')

    @staticmethod
    def decrypt_data(encrypted_data: str, key: bytes) -> str:
        """AES-256解密

        Args:
            encrypted_data: Base64编码的密文
            key: 加密密钥

        Returns:
            解密后的数据
        """
        data = base64.b64decode(encrypted_data)
        iv = data[:16]
        ct = data[16:]
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
        pt = unpad(cipher.decrypt(ct), AES.block_size)
        return pt.decode('utf-8')

    @staticmethod
    def encrypt_bytes(data: bytes, key: bytes) -> bytes:
        """AES-256-CBC 加密二进制数据

        Args:
            data: 待加密的原始字节
            key: 32 字节密钥

        Returns:
            bytes: 16 字节 IV + 密文
        """
        cipher = AES.new(key, AES.MODE_CBC)
        ct = cipher.encrypt(pad(data, AES.block_size))
        return cipher.iv + ct

    @staticmethod
    def decrypt_bytes(payload: bytes, key: bytes) -> bytes:
        """AES-256-CBC 解密二进制数据（encrypt_bytes 的逆操作）

        Args:
            payload: 16 字节 IV + 密文
            key: 32 字节密钥

        Returns:
            bytes: 原始字节
        """
        iv, ct = payload[:16], payload[16:]
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
        return unpad(cipher.decrypt(ct), AES.block_size)


class EvidenceFileUtil:
    """证据材料文件加密存储工具（P2 落地 AES-256 静态加密）

    落盘文件格式：b'DSRA-ENC1:' + 16 字节 IV + AES-256-CBC 密文
    密钥：由 config.DB_ENCRYPTION_KEY 经 PBKDF2 派生。密钥与证据文件分离存储
    （密钥在数据库内、密文在 evidence 目录），单独拷贝 evidence 目录无法读取内容。
    兼容：不带魔术头的历史明文证据文件按原样读取，无需迁移。
    """

    MAGIC = b"DSRA-ENC1:"

    @staticmethod
    def get_key() -> bytes:
        """派生证据加密密钥"""
        from config import DB_ENCRYPTION_KEY
        return EncryptionUtil.generate_key(DB_ENCRYPTION_KEY)

    @classmethod
    def is_encrypted(cls, file_path: str) -> bool:
        """判断文件是否为本工具加密的文件"""
        try:
            with open(file_path, 'rb') as f:
                return f.read(len(cls.MAGIC)) == cls.MAGIC
        except OSError:
            return False

    @classmethod
    def encrypt_file_to(cls, src_path: str, dst_path: str) -> int:
        """将源文件加密后写入目标路径

        Args:
            src_path: 原始文件路径
            dst_path: 加密后的落盘路径

        Returns:
            int: 落盘字节数（含魔术头与 IV）
        """
        with open(src_path, 'rb') as f:
            raw = f.read()
        payload = cls.MAGIC + EncryptionUtil.encrypt_bytes(raw, cls.get_key())
        with open(dst_path, 'wb') as f:
            f.write(payload)
        return len(payload)

    @classmethod
    def decrypt_payload(cls, payload: bytes) -> bytes:
        """解密完整密文负载（含魔术头）

        Raises:
            ValueError: 负载不含魔术头（不是加密文件）
        """
        if not payload.startswith(cls.MAGIC):
            raise ValueError("不是本工具加密的证据文件")
        return EncryptionUtil.decrypt_bytes(payload[len(cls.MAGIC):], cls.get_key())

    @classmethod
    def open_for_view(cls, file_path: str) -> str:
        """返回可直接用系统程序打开的文件路径

        加密文件解密到系统临时目录（进程退出时自动清理）；
        历史明文文件原样返回路径。
        """
        if not cls.is_encrypted(file_path):
            return file_path
        with open(file_path, 'rb') as f:
            raw = cls.decrypt_payload(f.read())
        base = os.path.basename(file_path)
        tmp_path = os.path.join(
            tempfile.gettempdir(), f"dsra_view_{os.getpid()}_{base}.tmp"
        )
        with open(tmp_path, 'wb') as f:
            f.write(raw)
        atexit.register(cls._safe_remove, tmp_path)
        return tmp_path

    @staticmethod
    def _safe_remove(path: str):
        """静默删除临时文件"""
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass


class DateUtil:
    """日期工具类"""

    @staticmethod
    def format_date(dt: datetime, format_str: str = "%Y-%m-%d %H:%M:%S") -> str:
        """格式化日期时间

        Args:
            dt: 日期时间对象
            format_str: 格式字符串

        Returns:
            格式化后的字符串
        """
        return dt.strftime(format_str) if dt else ""

    @staticmethod
    def parse_date(date_str: str, format_str: str = "%Y-%m-%d") -> datetime:
        """解析日期字符串

        Args:
            date_str: 日期字符串
            format_str: 格式字符串

        Returns:
            日期时间对象
        """
        return datetime.strptime(date_str, format_str)

    @staticmethod
    def validate_date_range(start_date: str, end_date: str, format_str: str = "%Y-%m-%d") -> tuple:
        """验证日期范围有效性

        Args:
            start_date: 开始日期字符串
            end_date: 结束日期字符串
            format_str: 日期格式

        Returns:
            (是否有效, 错误信息)
        """
        try:
            start_dt = datetime.strptime(start_date, format_str)
            end_dt = datetime.strptime(end_date, format_str)
        except ValueError as e:
            return False, f"日期格式错误: {e}"

        if start_dt > end_dt:
            return False, "开始日期不能晚于结束日期"

        # 检查日期是否过于久远或未来
        today = datetime.now()
        if start_dt > today:
            return False, "开始日期不能是未来日期"

        return True, ""


class ChartUtil:
    """图表工具类"""

    @staticmethod
    def setup_chinese_font():
        """配置中文字体"""
        # 尝试使用常见的中文字体
        fonts = ['SimHei', 'Microsoft YaHei', 'WenQuanYi Micro Hei', 'DejaVu Sans']
        for font in fonts:
            try:
                plt.rcParams['font.sans-serif'] = [font]
                plt.rcParams['axes.unicode_minus'] = False
                return
            except:
                continue
        print("警告: 未找到可用的中文字体，图表中中文可能显示为乱码")

    @staticmethod
    def create_risk_level_pie_chart(risk_counts: dict, save_path: str = None) -> Optional[BytesIO]:
        """创建风险等级分布饼图

        Args:
            risk_counts: 风险等级统计 {high: 数量, medium: 数量, low: 数量}
            save_path: 保存路径（可选）

        Returns:
            图像字节流(如果save_path为None),否则返回None
        """
        ChartUtil.setup_chinese_font()

        fig, ax = plt.subplots(figsize=(8, 6))

        labels = ['高风险', '中风险', '低风险']
        sizes = [risk_counts.get('high', 0), risk_counts.get('medium', 0), risk_counts.get('low', 0)]
        colors = ['#FF4444', '#FFA500', '#4CAF50']
        explode = (0.05, 0.05, 0.05)

        ax.pie(sizes, explode=explode, labels=labels, colors=colors, autopct='%1.1f%%',
               shadow=True, startangle=90)
        ax.set_title('风险等级分布', fontsize=14, fontweight='bold')

        # 如果有保存路径，保存图片
        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')
            plt.close()
            return None
        else:
            # 返回字节流
            buf = BytesIO()
            plt.savefig(buf, format='png', dpi=300, bbox_inches='tight')
            plt.close()
            buf.seek(0)
            return buf

    @staticmethod
    def create_risk_dimension_bar_chart(dimension_counts: dict, save_path: str = None) -> Optional[BytesIO]:
        """创建风险维度分布柱状图

        Args:
            dimension_counts: 风险维度统计
            save_path: 保存路径（可选）

        Returns:
            图像字节流(如果save_path为None),否则返回None
        """
        ChartUtil.setup_chinese_font()

        fig, ax = plt.subplots(figsize=(10, 6))

        dimensions = list(dimension_counts.keys())
        counts = list(dimension_counts.values())

        bars = ax.bar(dimensions, counts, color=['#FF6B6B', '#4ECDC4', '#45B7D1', '#96CEB4'])

        # 设置标题和标签
        ax.set_title('各维度风险数量分布', fontsize=14, fontweight='bold')
        ax.set_xlabel('风险维度', fontsize=12)
        ax.set_ylabel('风险数量', fontsize=12)

        # 在柱子上显示数值
        for bar in bars:
            height = bar.get_height()
            ax.text(bar.get_x() + bar.get_width()/2., height,
                   f'{int(height)}',
                   ha='center', va='bottom', fontsize=10)

        plt.xticks(rotation=45, ha='right')
        plt.tight_layout()

        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')
            plt.close()
            return None
        else:
            buf = BytesIO()
            plt.savefig(buf, format='png', dpi=300, bbox_inches='tight')
            plt.close()
            buf.seek(0)
            return buf


class ReportUtil:
    """报告工具类"""

    @staticmethod
    def get_risk_level_name(level: str) -> str:
        """获取风险等级中文名称

        Args:
            level: 风险等级代码（high/medium/low）

        Returns:
            中文名称
        """
        level_map = {
            'high': '高',
            'medium': '中',
            'low': '低'
        }
        return level_map.get(level, '未知')

    @staticmethod
    def get_activity_type_description(type: str) -> str:
        """获取数据处理活动类型描述

        Args:
            type: 活动类型

        Returns:
            类型描述
        """
        descriptions = {
            '收集': '从外部获取数据的过程',
            '存储': '将数据保存在存储介质上的过程',
            '使用和加工': '对数据进行处理、分析、加工的过程',
            '传输': '在不同系统或网络之间传输数据的过程',
            '提供': '向第三方提供数据的过程',
            '公开': '向公众披露数据的过程',
            '删除': '永久移除数据的过程',
            '出境': '将数据传输到境外的过程',
            '委托处理': '委托第三方处理数据的过程',
            '共同处理': '与第三方共同处理数据的过程'
        }
        return descriptions.get(type, '')


class ConfigUtil:
    """配置工具类"""

    @staticmethod
    def validate_config(config: dict) -> tuple:
        """验证配置文件有效性

        Args:
            config: 配置字典

        Returns:
            (是否有效, 错误信息)
        """
        if not isinstance(config, dict):
            return False, "配置必须为字典类型"

        # 验证必需字段
        required_fields = ['db_name', 'encryption_enabled']
        for field in required_fields:
            if field not in config:
                return False, f"缺少必需字段: {field}"

        # 验证字段类型
        if not isinstance(config['db_name'], str):
            return False, "db_name必须为字符串"

        if not isinstance(config['encryption_enabled'], bool):
            return False, "encryption_enabled必须为布尔值"

        # 验证风险等级配置
        if 'risk_levels' in config:
            risk_levels = config['risk_levels']
            if not isinstance(risk_levels, dict):
                return False, "risk_levels必须为字典"

            for level, config_data in risk_levels.items():
                if not isinstance(config_data, dict):
                    return False, f"风险等级{level}配置必须为字典"

                if 'min_score' not in config_data or 'max_score' not in config_data:
                    return False, f"风险等级{level}缺少min_score或max_score"

                if not isinstance(config_data['min_score'], (int, float)) or \
                   not isinstance(config_data['max_score'], (int, float)):
                    return False, f"风险等级{level}的分数必须为数字"

        return True, ""

    @staticmethod
    def load_config(config_path: str) -> dict:
        """加载配置文件

        Args:
            config_path: 配置文件路径

        Returns:
            配置字典
        """
        if os.path.exists(config_path):
            try:
                with open(config_path, 'r', encoding='utf-8') as f:
                    config = json.load(f)

                # 验证配置有效性
                is_valid, error_msg = ConfigUtil.validate_config(config)
                if not is_valid:
                    print(f"配置文件验证失败: {error_msg}")
                    return {}

                return config
            except json.JSONDecodeError as e:
                print(f"配置文件JSON解析失败: {e}")
                return {}
            except Exception as e:
                print(f"加载配置文件失败: {e}")
                return {}
        return {}

    @staticmethod
    def save_config(config: dict, config_path: str) -> bool:
        """保存配置文件

        Args:
            config: 配置字典
            config_path: 配置文件路径

        Returns:
            是否保存成功
        """
        # 验证配置
        is_valid, error_msg = ConfigUtil.validate_config(config)
        if not is_valid:
            print(f"配置验证失败: {error_msg}")
            return False

        try:
            # 确保目录存在
            config_dir = os.path.dirname(config_path)
            if config_dir and not os.path.exists(config_dir):
                os.makedirs(config_dir)

            with open(config_path, 'w', encoding='utf-8') as f:
                json.dump(config, f, ensure_ascii=False, indent=2)
            return True
        except Exception as e:
            print(f"保存配置文件失败: {e}")
            return False


class ErrorUtil:
    """错误处理工具类"""

    # 存储最近显示的错误,避免重复显示
    _recent_errors = {}
    _error_timeout = 5.0  # 5秒内相同错误不重复显示

    @staticmethod
    def should_show_error(error_key: str) -> bool:
        """检查是否应该显示该错误(避免重复显示)

        Args:
            error_key: 错误唯一标识

        Returns:
            是否应该显示
        """
        import time

        current_time = time.time()
        last_time = ErrorUtil._recent_errors.get(error_key, 0)

        if current_time - last_time < ErrorUtil._error_timeout:
            return False

        ErrorUtil._recent_errors[error_key] = current_time

        # 清理过期错误记录(超过10秒的)
        ErrorUtil._recent_errors = {
            k: v for k, v in ErrorUtil._recent_errors.items()
            if current_time - v < 10.0
        }

        return True

    @staticmethod
    def log_error(error_msg: str, context: str = ""):
        """记录错误日志

        Args:
            error_msg: 错误信息
            context: 错误上下文
        """
        import logging
        from datetime import datetime

        if context:
            print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [{context}] {error_msg}")
        else:
            print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {error_msg}")

        # 也可以写入日志文件
        logging.error(f"{context}: {error_msg}" if context else error_msg)


class UIStyleUtil:
    """UI样式工具类"""
    
    LINE_EDIT_STYLE = """
        QLineEdit {
            padding: 8px;
            font-size: 13px;
            border: 1px solid #ccc;
            border-radius: 4px;
            background-color: white;
            min-height: 20px;
        }
        QLineEdit:focus {
            border: 2px solid #0078d4;
            background-color: #f8f9fa;
        }
        QLineEdit:hover {
            border: 1px solid #0078d4;
        }
        QLineEdit:disabled {
            background-color: #f0f0f0;
            color: #666;
        }
    """
    
    TEXT_EDIT_STYLE = """
        QTextEdit {
            padding: 8px;
            font-size: 13px;
            border: 1px solid #ccc;
            border-radius: 4px;
            background-color: white;
        }
        QTextEdit:focus {
            border: 2px solid #0078d4;
            background-color: #f8f9fa;
        }
        QTextEdit:hover {
            border: 1px solid #0078d4;
        }
        QTextEdit:disabled {
            background-color: #f0f0f0;
            color: #666;
        }
    """
    
    COMBO_BOX_STYLE = """
        QComboBox {
            padding: 8px;
            font-size: 13px;
            border: 1px solid #ccc;
            border-radius: 4px;
            background-color: white;
            min-height: 20px;
        }
        QComboBox:focus {
            border: 2px solid #0078d4;
        }
        QComboBox:hover {
            border: 1px solid #0078d4;
        }
        QComboBox::drop-down {
            border: none;
            width: 30px;
        }
        QComboBox::down-arrow {
            width: 12px;
            height: 12px;
        }
        QComboBox QAbstractItemView {
            border: 1px solid #ccc;
            background-color: white;
            selection-background-color: #0078d4;
            selection-color: white;
        }
    """
    
    DATE_EDIT_STYLE = """
        QDateEdit {
            padding: 8px;
            font-size: 13px;
            border: 1px solid #ccc;
            border-radius: 4px;
            background-color: white;
            min-height: 20px;
        }
        QDateEdit:focus {
            border: 2px solid #0078d4;
        }
        QDateEdit:hover {
            border: 1px solid #0078d4;
        }
        QDateEdit::drop-down {
            border: none;
            width: 30px;
        }
    """
    
    BUTTON_STYLE = """
        QPushButton {
            padding: 8px 16px;
            font-size: 13px;
            border: 1px solid #0078d4;
            border-radius: 4px;
            background-color: #0078d4;
            color: white;
            min-width: 80px;
            min-height: 28px;
        }
        QPushButton:hover {
            background-color: #106ebe;
            border: 1px solid #106ebe;
        }
        QPushButton:pressed {
            background-color: #005a9e;
        }
        QPushButton:disabled {
            background-color: #f0f0f0;
            color: #999;
            border: 1px solid #ccc;
        }
    """
    
    BUTTON_SECONDARY_STYLE = """
        QPushButton {
            padding: 8px 16px;
            font-size: 13px;
            border: 1px solid #ccc;
            border-radius: 4px;
            background-color: white;
            color: #333;
            min-width: 80px;
            min-height: 28px;
        }
        QPushButton:hover {
            background-color: #f0f0f0;
            border: 1px solid #999;
        }
        QPushButton:pressed {
            background-color: #e0e0e0;
        }
    """
    
    TABLE_STYLE = """
        QTableWidget {
            border: 1px solid #ccc;
            border-radius: 4px;
            background-color: white;
            gridline-color: #e0e0e0;
        }
        QTableWidget::item {
            padding: 5px;
        }
        QTableWidget::item:selected {
            background-color: #0078d4;
            color: white;
        }
        QHeaderView::section {
            background-color: #f5f5f5;
            padding: 8px;
            border: 1px solid #ccc;
            font-weight: bold;
        }
    """
    
    GROUP_BOX_STYLE = """
        QGroupBox {
            font-weight: bold;
            font-size: 13px;
            border: 1px solid #ccc;
            border-radius: 6px;
            margin-top: 10px;
            padding-top: 10px;
        }
        QGroupBox::title {
            subcontrol-origin: margin;
            left: 10px;
            padding: 0 5px;
        }
    """
    
    LABEL_STYLE = """
        QLabel {
            font-size: 13px;
            color: #333;
        }
    """
    
    @staticmethod
    def apply_line_edit_style(widget):
        """应用单行文本框样式"""
        widget.setStyleSheet(UIStyleUtil.LINE_EDIT_STYLE)
        widget.setMinimumHeight(36)
    
    @staticmethod
    def apply_text_edit_style(widget, min_height=80):
        """应用多行文本框样式"""
        widget.setStyleSheet(UIStyleUtil.TEXT_EDIT_STYLE)
        widget.setMinimumHeight(min_height)
    
    @staticmethod
    def apply_combo_box_style(widget):
        """应用下拉框样式"""
        widget.setStyleSheet(UIStyleUtil.COMBO_BOX_STYLE)
        widget.setMinimumHeight(36)
    
    @staticmethod
    def apply_date_edit_style(widget):
        """应用日期选择框样式"""
        widget.setStyleSheet(UIStyleUtil.DATE_EDIT_STYLE)
        widget.setMinimumHeight(36)
    
    @staticmethod
    def apply_button_style(widget, primary=True):
        """应用按钮样式"""
        if primary:
            widget.setStyleSheet(UIStyleUtil.BUTTON_STYLE)
        else:
            widget.setStyleSheet(UIStyleUtil.BUTTON_SECONDARY_STYLE)
        widget.setMinimumHeight(36)
    
    @staticmethod
    def apply_table_style(widget):
        """应用表格样式"""
        widget.setStyleSheet(UIStyleUtil.TABLE_STYLE)
    
    @staticmethod
    def apply_group_box_style(widget):
        """应用分组框样式"""
        widget.setStyleSheet(UIStyleUtil.GROUP_BOX_STYLE)
    
    @staticmethod
    def apply_label_style(widget):
        """应用标签样式"""
        widget.setStyleSheet(UIStyleUtil.LABEL_STYLE)


if __name__ == "__main__":
    # 测试工具类
    print("密码验证测试:")
    valid, msg = PasswordUtil.validate_password("Test@123")
    print(f"Test@123: {valid}, {msg}")

    print("\n日期格式化测试:")
    now = datetime.now()
    print(DateUtil.format_date(now))

    print("\n风险等级名称测试:")
    print(ReportUtil.get_risk_level_name('high'))
