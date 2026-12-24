"""
单机版数据安全风险评估软件 - 项目配置文件
"""

# 项目信息（整改 O21：统一版本口径——与启动脚本/关于框一致，config 为单一事实源）
PROJECT_NAME = "单机版数据安全风险评估软件"
VERSION = "1.1.0"
DESCRIPTION = "基于GB/T45577-2025标准的单机版数据安全风险评估工具"

# 技术栈
PYTHON_VERSION = "3.9+"
GUI_FRAMEWORK = "PyQt6"
DATABASE = "SQLite 3"
# 安全态势如实描述（整改 R2b）：AES-256 仅用于佐证材料文件静态加密；
# SQLite 数据库文件本身未加密。证书加密密钥治理见 EvidenceFileUtil。
ENCRYPTION = "证据文件 AES-256-CBC（数据库文件未加密）"

# 依赖包：以 requirements.txt 为准（整改 R16：删除无引用的重复清单）

# 数据库配置
DB_NAME = "dsra.db"
# 整改 R2a：仅作为历史 DSRA-ENC1 证据文件的解密回退；新证据使用 data/evidence.key 随机主密钥
DB_ENCRYPTION_KEY = "dsra_encryption_key"
BACKUP_DIR = "backups"
BACKUP_EXTENSION = ".dbbak"

# 风险等级配置（乘积法 1-25 分制，与 risk_engine.py 口径一致）
# 风险得分 = 危害程度 × 发生可能性；实际生效阈值可在系统配置中调整
RISK_LEVELS = {
    # color 与 ui/ui_styles.RISK_COLORS['chart'] 保持一致（风险等级语义色板）
    "high": {"name": "高", "min_score": 15, "color": "#EF4444"},
    "medium": {"name": "中", "min_score": 6, "color": "#F59E0B"},
    "low": {"name": "低", "min_score": 1, "color": "#10B981"}
}

# 数据处理活动类型
DATA_ACTIVITY_TYPES = [
    "收集",
    "存储",
    "使用和加工",
    "传输",
    "提供",
    "公开",
    "删除",
    "出境",
    "委托处理",
    "共同处理"
]

# 风险识别维度
RISK_DIMENSIONS = [
    "数据安全管理",
    "数据处理活动",
    "数据安全技术",
    "个人信息保护"
]

# 日志配置
LOG_RETENTION_DAYS = 365
LOG_LEVEL = "INFO"

# 报告模板
REPORT_TEMPLATE = "network_data_security_risk_assessment_template.docx"

# 界面配置（整改 R16：删除无引用的 WINDOW_SIZE/WINDOW_ICON）
WINDOW_TITLE = f"{PROJECT_NAME} v{VERSION}"
