"""
单机版数据安全风险评估软件 - 项目配置文件
"""

# 项目信息
PROJECT_NAME = "单机版数据安全风险评估软件"
VERSION = "1.0.0"
DESCRIPTION = "基于GB/T45577-2025标准的单机版数据安全风险评估工具"

# 技术栈
PYTHON_VERSION = "3.9+"
GUI_FRAMEWORK = "PyQt6"
DATABASE = "SQLite 3"
ENCRYPTION = "AES-256"

# 依赖包
REQUIREMENTS = [
    "PyQt6>=6.5.0",
    "pycryptodome>=3.18.0",
    "reportlab>=3.6.12",
    "matplotlib>=3.7.0",
    "python-docx>=0.8.11",
    "openpyxl>=3.1.0",
    "pillow>=10.0.0",
]

# 数据库配置
DB_NAME = "dsra.db"
DB_ENCRYPTION_KEY = "dsra_encryption_key"
BACKUP_DIR = "backups"
BACKUP_EXTENSION = ".dbbak"

# 风险等级配置（乘积法 1-25 分制，与 risk_engine.py 口径一致）
# 风险得分 = 危害程度 × 发生可能性；实际生效阈值可在系统配置中调整
RISK_LEVELS = {
    "high": {"name": "高", "min_score": 15, "color": "#FF4444"},
    "medium": {"name": "中", "min_score": 6, "color": "#FFA500"},
    "low": {"name": "低", "min_score": 1, "color": "#4CAF50"}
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

# 界面配置
WINDOW_SIZE = "1280x800"
WINDOW_TITLE = f"{PROJECT_NAME} v{VERSION}"
WINDOW_ICON = "assets/icon.png"

# 数据路径配置
DATA_DIR = "data"
EXPORT_DIR = "exports"
TEMP_DIR = "temp"
