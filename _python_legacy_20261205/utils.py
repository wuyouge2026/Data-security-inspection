"""
单机版数据安全风险评估软件 - 工具类
"""

import os
import sys
import json
import atexit
import hashlib
import logging
import tempfile
from datetime import datetime
from typing import Optional
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util.Padding import pad, unpad
import base64
import bcrypt
import matplotlib
matplotlib.use("Agg")  # 整改 O4：纯出图场景使用无 GUI 后端，与 Qt 事件循环解耦
import matplotlib.pyplot as plt
import matplotlib.font_manager as fm
from io import BytesIO


def _get_base_dir():
    """获取程序运行目录（兼容 PyInstaller 打包，与 database.py 口径一致）"""
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


# 应用级日志（整改 R17）：统一 logger，主入口 setup_logging() 后生效
logger = logging.getLogger("dsra")


def setup_logging(level: str = "INFO"):
    """初始化应用日志：logs/dsra.log 追加写；重复调用幂等。

    Args:
        level: 日志级别字符串（来自 config.LOG_LEVEL）
    """
    if logger.handlers:
        return logger
    logger.setLevel(getattr(logging, str(level).upper(), logging.INFO))
    try:
        log_dir = os.path.join(_get_base_dir(), "logs")
        os.makedirs(log_dir, exist_ok=True)
        handler = logging.FileHandler(
            os.path.join(log_dir, "dsra.log"), encoding="utf-8")
        handler.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        logger.addHandler(handler)
    except OSError:
        # 日志目录不可写时退回 stderr，不影响主流程
        logging.basicConfig(level=logger.level)
    return logger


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
    def derive_key(secret: bytes, salt: bytes) -> bytes:
        """从二进制主密钥派生 AES 密钥（整改 R2a：主密钥随机、盐逐文件随机）"""
        return PBKDF2(secret, salt, dkLen=32, count=100000)

    @staticmethod
    def generate_key(password: str, salt: bytes = None) -> bytes:
        """从密码生成加密密钥（V1 遗留路径专用，固定盐仅向后兼容保留）

        Args:
            password: 密码
            salt: 盐值

        Returns:
            加密密钥
        """
        if salt is None:
            salt = b'DSRA_SALT_VALUE'  # V1 遗留固定盐：仅解密历史 DSRA-ENC1 文件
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
    """证据材料文件加密存储工具（整改 R2a：随机主密钥 + 版本化魔术头）

    落盘格式（V2，现行）：
        b'DSRA-ENC2:' + 16 字节随机盐 + 16 字节 IV + AES-256-CBC 密文
        密钥 = PBKDF2(主密钥, 每文件随机盐)；主密钥为 32 字节随机值，
        存于 data/evidence.key（创建时尽力设置仅当前用户可读 ACL）。
        修复审计 P1-2：旧方案密钥派生自公开常量，可被任何持包者离线解密。

    兼容（V1，历史）：
        b'DSRA-ENC1:' + 16 字节 IV + AES-256-CBC 密文
        密钥 = PBKDF2(config.DB_ENCRYPTION_KEY, 固定盐)。仅用于解密历史文件。

    兼容：不带魔术头的历史明文证据文件按原样读取，无需迁移。
    """

    MAGIC_V1 = b"DSRA-ENC1:"
    MAGIC_V2 = b"DSRA-ENC2:"
    MAGIC = MAGIC_V1  # 兼容旧引用
    _master_secret = None

    @staticmethod
    def _key_file_path() -> str:
        """证据主密钥文件路径（data/evidence.key）"""
        return os.path.join(_get_base_dir(), "data", "evidence.key")

    @classmethod
    def _get_master_secret(cls) -> bytes:
        """读取/生成 32 字节主密钥（进程内缓存，多实例用独占创建防竞态）"""
        if cls._master_secret:
            return cls._master_secret
        path = cls._key_file_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="ascii") as fh:
                    secret = base64.b64decode(fh.read().strip())
                if len(secret) != 32:
                    raise ValueError("密钥长度非法")
                cls._master_secret = secret
                return secret
            except Exception:
                # 密钥文件损坏：改名保留现场后重建（旧 V2 文件将无法解密，需人工评估）
                try:
                    os.replace(path, path + ".corrupt."
                               + datetime.now().strftime("%Y%m%d_%H%M%S"))
                except OSError:
                    pass
        secret = os.urandom(32)
        try:
            with open(path, "x", encoding="ascii") as fh:
                fh.write(base64.b64encode(secret).decode("ascii"))
            cls._restrict_key_file(path)
        except FileExistsError:
            pass  # 另一实例已创建 → 下方统一重读
        with open(path, "r", encoding="ascii") as fh:
            secret = base64.b64decode(fh.read().strip())
        if len(secret) != 32:
            raise IOError(f"证据主密钥文件无效：{path}")
        cls._master_secret = secret
        return secret

    @staticmethod
    def _restrict_key_file(path: str):
        """尽力将密钥文件限制为仅当前用户可读（失败不影响功能）"""
        try:
            if os.name == "nt":
                import subprocess
                user = os.environ.get("USERNAME")
                if user:
                    subprocess.run(
                        ["icacls", path, "/inheritance:r", "/grant:r", f"{user}:F"],
                        check=False,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
            else:
                os.chmod(path, 0o600)
        except Exception:
            pass

    @staticmethod
    def get_key() -> bytes:
        """V1 遗留密钥（仅解密历史 DSRA-ENC1 文件；新文件不再使用）"""
        from config import DB_ENCRYPTION_KEY
        return EncryptionUtil.generate_key(DB_ENCRYPTION_KEY)

    @classmethod
    def is_encrypted(cls, file_path: str) -> bool:
        """判断文件是否为本工具加密的文件（V1/V2 均识别）"""
        try:
            with open(file_path, 'rb') as f:
                head = f.read(len(cls.MAGIC_V2))
            return head in (cls.MAGIC_V1, cls.MAGIC_V2)
        except OSError:
            return False

    @classmethod
    def encrypt_file_to(cls, src_path: str, dst_path: str) -> int:
        """将源文件加密后写入目标路径（V2：随机主密钥 + 每文件随机盐）

        Returns:
            int: 落盘字节数（含魔术头、盐与 IV）
        """
        with open(src_path, 'rb') as f:
            raw = f.read()
        salt = os.urandom(16)
        key = EncryptionUtil.derive_key(cls._get_master_secret(), salt)
        payload = cls.MAGIC_V2 + salt + EncryptionUtil.encrypt_bytes(raw, key)
        with open(dst_path, 'wb') as f:
            f.write(payload)
        return len(payload)

    @classmethod
    def encrypt_to_evidence_dir(cls, upload_dir: str, result_id,
                                src_path: str, file_name: str) -> tuple:
        """加密源文件到证据目录，使用唯一落盘名（整改 R5 防同名覆盖）。

        Returns:
            tuple: (target_path, content_sha256, written_bytes)
        """
        os.makedirs(upload_dir, exist_ok=True)
        with open(src_path, 'rb') as f:
            raw = f.read()
        digest = hashlib.sha256(raw).hexdigest()
        salt = os.urandom(16)
        key = EncryptionUtil.derive_key(cls._get_master_secret(), salt)
        payload = cls.MAGIC_V2 + salt + EncryptionUtil.encrypt_bytes(raw, key)
        # 微秒级时间戳：同一秒内同名同内容的重复上传也不撞名
        ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        store_name = f"{result_id}_{ts}_{digest[:8]}_{file_name}"
        target_path = os.path.join(upload_dir, store_name)
        with open(target_path, 'wb') as f:
            f.write(payload)
        return target_path, digest, len(payload)

    @classmethod
    def decrypt_payload(cls, payload: bytes) -> bytes:
        """解密完整密文负载（含魔术头；V2/V1 自动识别）

        Raises:
            ValueError: 负载不含合法魔术头（不是加密文件）
        """
        if payload.startswith(cls.MAGIC_V2):
            body = payload[len(cls.MAGIC_V2):]
            salt, ct = body[:16], body[16:]
            key = EncryptionUtil.derive_key(cls._get_master_secret(), salt)
            return EncryptionUtil.decrypt_bytes(ct, key)
        if payload.startswith(cls.MAGIC_V1):
            return EncryptionUtil.decrypt_bytes(payload[len(cls.MAGIC_V1):], cls.get_key())
        raise ValueError("不是本工具加密的证据文件")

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


class CredentialVault:
    """数据库核查凭据口令保险箱（复用证据主密钥，AES-256-CBC + 随机盐）"""

    MAGIC = b"DSRA-CRED2:"

    @classmethod
    def encrypt_password(cls, password: str) -> str:
        if not password:
            return ""
        salt = os.urandom(16)
        key = EncryptionUtil.derive_key(EvidenceFileUtil._get_master_secret(), salt)
        payload = cls.MAGIC + salt + EncryptionUtil.encrypt_bytes(password.encode("utf-8"), key)
        return base64.b64encode(payload).decode("ascii")

    @classmethod
    def decrypt_password(cls, blob: str) -> str:
        if not blob:
            return ""
        try:
            payload = base64.b64decode(blob.encode("ascii"))
            if not payload.startswith(cls.MAGIC):
                return ""
            body = payload[len(cls.MAGIC):]
            salt, ct = body[:16], body[16:]
            key = EncryptionUtil.derive_key(EvidenceFileUtil._get_master_secret(), salt)
            return EncryptionUtil.decrypt_bytes(ct, key).decode("utf-8")
        except Exception:
            return ""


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
        # 优先微软雅黑（含 Bold 字重，标题加粗不告警），其次黑体
        fonts = ['Microsoft YaHei', 'SimHei', 'HarmonyOS Sans SC', 'WenQuanYi Micro Hei', 'DejaVu Sans']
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

        # 尺寸与显示区匹配（避免大图缩小后文字模糊）；
        # 颜色与 ui/ui_styles.RISK_COLORS['chart'] 语义色板保持一致
        fig, ax = plt.subplots(figsize=(5.2, 3.8))

        labels = ['高风险', '中风险', '低风险']
        sizes = [risk_counts.get('high', 0), risk_counts.get('medium', 0), risk_counts.get('low', 0)]
        colors = ['#EF4444', '#F59E0B', '#10B981']
        explode = (0.04, 0.04, 0.04)

        ax.pie(sizes, explode=explode, labels=labels, colors=colors,
               autopct='%1.1f%%', startangle=90,
               textprops={'fontsize': 11},
               wedgeprops={'edgecolor': 'white', 'linewidth': 1.5})
        ax.set_title('风险等级分布', fontsize=13, fontweight='bold')

        # 如果有保存路径，保存图片
        if save_path:
            plt.savefig(save_path, dpi=200, bbox_inches='tight')
            plt.close()
            return None
        else:
            # 返回字节流
            buf = BytesIO()
            plt.savefig(buf, format='png', dpi=200, bbox_inches='tight')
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

        fig, ax = plt.subplots(figsize=(6.5, 3.8))

        dimensions = list(dimension_counts.keys())
        counts = list(dimension_counts.values())

        # 设计系统色板（与 ui_styles 令牌一致），维度数量可变，循环取色
        palette = ['#0032B4', '#FFCD00', '#1F85DF', '#059669', '#D97706']
        bar_colors = [palette[i % len(palette)] for i in range(len(dimensions))]
        bars = ax.bar(dimensions, counts, color=bar_colors, width=0.55)

        # 设置标题和标签
        ax.set_title('各维度风险数量分布', fontsize=13, fontweight='bold')
        ax.set_xlabel('风险维度', fontsize=11)
        ax.set_ylabel('风险数量', fontsize=11)
        ax.grid(axis='y', color='#E0E0E1', linewidth=0.8, alpha=0.8)
        ax.set_axisbelow(True)
        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)

        # 在柱子上显示数值
        for bar in bars:
            height = bar.get_height()
            ax.text(bar.get_x() + bar.get_width()/2., height,
                   f'{int(height)}',
                   ha='center', va='bottom', fontsize=10)

        plt.xticks(rotation=30, ha='right')
        plt.tight_layout()

        if save_path:
            plt.savefig(save_path, dpi=200, bbox_inches='tight')
            plt.close()
            return None
        else:
            buf = BytesIO()
            plt.savefig(buf, format='png', dpi=200, bbox_inches='tight')
            plt.close()
            buf.seek(0)
            return buf

    @staticmethod
    def build_default_diagram_data(flow_records):
        """将数据流向清单转换为图数据（自动布局），供自动渲染与手工编辑画布共用。

        坐标体系：画布像素坐标 W=1000, H=620；三列 x=135/500/865，列内纵向均分。

        Args:
            flow_records: data_asset_flow 记录列表（dict）

        Returns:
            tuple: (nodes, edges)
            nodes: [{'id': 'n1', 'col': 0|1|2, 'label': str, 'x': int, 'y': int}]
            edges: [{'id': 'e1', 'source': 'n1', 'target': 'n2', 'label': str}]
                   每条流向记录产生 来源→场景、场景→去向 两条边；
                   数据集描述标注在 来源→场景 边上。
        """
        CANVAS_W, CANVAS_H = 1000, 620
        col_x = {0: 135, 1: 500, 2: 865}

        records = [r for r in (flow_records or [])
                   if (r.get('data_source') or r.get('data_destination'))]
        nodes, edges = [], []
        if not records:
            return nodes, edges

        sources, scenes, dests = [], [], []
        raw_edges = []
        for r in records:
            s = (r.get('data_source') or '').strip() or '（未知来源）'
            sc = (r.get('business_info_name') or r.get('scene_code') or '').strip() or '（未命名场景）'
            d = (r.get('data_destination') or '').strip() or '（未知去向）'
            ds = (r.get('dataset_description') or '').strip()
            if s not in sources:
                sources.append(s)
            if sc not in scenes:
                scenes.append(sc)
            if d not in dests:
                dests.append(d)
            raw_edges.append((s, sc, d, ds))

        def layout_col(items, col):
            n = len(items)
            top, bottom = 90, 540
            if n == 1:
                return [(col_x[col], (top + bottom) // 2)]
            step = (top - bottom) / (n - 1)
            return [(col_x[col], top - i * step) for i in range(n)]

        pos_s = layout_col(sources, 0)
        pos_c = layout_col(scenes, 1)
        pos_d = layout_col(dests, 2)

        node_id = {}
        nid = 0
        for col, items, positions in ((0, sources, pos_s), (1, scenes, pos_c), (2, dests, pos_d)):
            for item, (x, y) in zip(items, positions):
                nid += 1
                node_id[(col, item)] = f'n{nid}'
                nodes.append({'id': f'n{nid}', 'col': col, 'label': item,
                              'x': int(x), 'y': int(y)})

        edges = []
        eid = 0
        for s, sc, d, ds in raw_edges:
            eid += 1
            edges.append({'id': f'e{eid}', 'source': node_id[(0, s)],
                          'target': node_id[(1, sc)], 'label': ds})
            eid += 1
            edges.append({'id': f'e{eid}', 'source': node_id[(1, sc)],
                          'target': node_id[(2, d)], 'label': ''})

        return nodes, edges

    @staticmethod
    def create_data_flow_diagram(flow_records, title='数据流图') -> Optional[BytesIO]:
        """基于数据流向清单生成数据流图（GB/T 45577-2025 7.4）

        布局：三列链路图 —— 数据来源 → 业务/系统场景 → 数据去向；
        连线上标注流转的数据集描述。节点与配色采用设计系统令牌同源色值。
        与手工编辑画布（ui/data_flow_editor.py）共用 build_default_diagram_data 布局。

        Args:
            flow_records: data_asset_flow 记录列表（dict）
            title: 图标题

        Returns:
            BytesIO PNG；无有效记录时返回 None
        """
        ChartUtil.setup_chinese_font()

        nodes, edges = ChartUtil.build_default_diagram_data(flow_records)
        if not nodes:
            return None

        # 像素坐标 → matplotlib 0-10 坐标（y 轴翻转）
        def to_m(x, y):
            return x / 100.0, (620 - y) / 62.0

        fig_h = 620 / 62.0 * 0.78 + 1.0
        fig, ax = plt.subplots(figsize=(9.6, fig_h))
        ax.set_xlim(0, 10)
        ax.set_ylim(0, 10)
        ax.axis('off')
        ax.set_title(title, fontsize=13, fontweight='bold', pad=12)

        node_style = {
            0: ('#D9E2F7', '#0032B4'),   # 来源：浅蓝底 / 主色边
            1: ('#E6F1FB', '#1F85DF'),   # 场景：更浅底 / 强调边
            2: ('#D1FAE5', '#059669'),   # 去向：浅绿底 / 成功边
        }
        col_titles = {0: '数据来源', 1: '业务 / 系统', 2: '数据去向'}
        box_w, box_h = 2.5, 0.78

        by_col = {0: [], 1: [], 2: []}
        for node in nodes:
            by_col[node['col']].append(node)

        for col, col_nodes in by_col.items():
            face, edge = node_style[col]
            if col_nodes:
                ax.text(col_nodes[0]['x'] / 100.0, 10 - 0.05, col_titles[col],
                        ha='center', va='bottom', fontsize=11, fontweight='bold', color='#4E4E4E')
            for node in col_nodes:
                x, y = to_m(node['x'], node['y'])
                ax.add_patch(plt.Rectangle(
                    (x - box_w / 2, y - box_h / 2), box_w, box_h,
                    facecolor=face, edgecolor=edge, linewidth=1.4,
                    joinstyle='round', zorder=2,
                ))
                label = node['label']
                text = label if len(label) <= 12 else label[:11] + '…'
                ax.text(x, y, text, ha='center', va='center',
                        fontsize=9.5, color='#1D1D1D', zorder=3)

        node_pos = {n['id']: to_m(n['x'], n['y']) for n in nodes}
        node_col = {n['id']: n['col'] for n in nodes}
        half_w = box_w / 2

        for edge in edges:
            s_id, t_id = edge['source'], edge['target']
            if s_id not in node_pos or t_id not in node_pos:
                continue
            xa, ya = node_pos[s_id]
            xb, yb = node_pos[t_id]
            # 起止点裁剪到节点边界（中心连线方向）
            dx, dy = xb - xa, yb - ya
            # 起止点裁剪到节点框边界：横向主导用左右边界，纵向主导用上下边界
            if abs(dx) >= abs(dy):
                sx, sy = xa + (half_w if dx > 0 else -half_w), ya
                ex, ey = xb - (half_w if dx > 0 else -half_w), yb
            else:
                sx, sy = xa, ya + (box_h / 2 if dy > 0 else -box_h / 2)
                ex, ey = xb, yb - (box_h / 2 if dy > 0 else -box_h / 2)
            ax.annotate(
                '', xy=(ex, ey), xytext=(sx, sy),
                arrowprops=dict(arrowstyle='->', color='#ADADAD', lw=1.1,
                                connectionstyle='arc3,rad=0.06'),
                zorder=1,
            )
            if edge.get('label'):
                mx, my = (sx + ex) / 2, (sy + ey) / 2 + 0.25
                label = edge['label']
                ax.text(mx, my, label if len(label) <= 10 else label[:9] + '…',
                        ha='center', va='bottom', fontsize=7.5, color='#4E4E4E', zorder=3)

        buf = BytesIO()
        plt.savefig(buf, format='png', dpi=200, bbox_inches='tight')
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
