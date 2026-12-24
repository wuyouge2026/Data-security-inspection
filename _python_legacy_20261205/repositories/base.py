"""
单机版数据安全风险评估软件 - 数据库管理模块
"""

import sqlite3
import os
import sys
import threading
import logging
import time
from datetime import datetime
from contextlib import contextmanager
from typing import Dict, Any, Optional
from config import DB_NAME

# 整改 R17：数据库层统一日志（替代生产路径 print）
logger = logging.getLogger("dsra.database")

# 访谈题库版本号：题库内容/结构变更时递增，
# 触发启动时按 item_code 增量重种子（UPDATE-or-INSERT，保留 id 不破坏外键）
CURRENT_BANK_VERSION = 'v2-standard-a'

def _get_base_dir():
    """获取程序运行目录（兼容 PyInstaller 打包）

    O6 拆分：本文件位于 repositories/ 子包，非打包模式下需上溯一级
    回到项目根（与拆分前 database.py 位于项目根时口径一致）。
    """
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    else:
        return os.path.dirname(
            os.path.dirname(os.path.abspath(__file__)))

class DatabaseCore:
    """数据库核心：连接管理（锁/WAL）、建库迁移、备份恢复、文件 ACL、风险口径委托。

    O6 拆分：由原 DatabaseManager 原样迁入；各领域仓储 Mixin 依赖本类提供的
    _get_connection/_close_conn/_conn_ctx/_get_connection_unlocked 运行时解析。
    """


    def __init__(self, db_path: str = None, encryption_key: str = None):
        """初始化数据库管理器

        Args:
            db_path: 数据库文件路径
            encryption_key: 加密密钥
        """
        self.db_path = db_path or os.path.join(_get_base_dir(), "data", DB_NAME)
        self.encryption_key = encryption_key
        self._lock = threading.RLock()  # 可重入锁，同一线程可多次获取
        self._ensure_data_dir()
        self._init_database()
        # 整改 O14：库文件权限收敛（尽力，失败不影响功能）
        try:
            self._restrict_file_acl(self.db_path)
        except Exception:
            pass


    def _ensure_data_dir(self):
        """确保数据目录存在"""
        data_dir = os.path.dirname(self.db_path)
        if not os.path.exists(data_dir):
            os.makedirs(data_dir)


    def _get_connection(self) -> sqlite3.Connection:
        """获取数据库连接（线程安全，自动管理锁）

        整改 R1（审计 P1-1）：acquire 之后任何一步失败都必须释放锁，
        否则后续所有数据库操作永久阻塞（全局死锁）。
        整改 O1（优化清单）：启用 WAL + synchronous=NORMAL，后台线程与 UI
        读写不再互斥阻塞。
        """
        self._lock.acquire()
        try:
            conn = sqlite3.connect(self.db_path, timeout=30.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            return conn
        except Exception:
            self._lock.release()
            raise


    def _close_conn(self, conn: sqlite3.Connection):
        """关闭连接并释放锁（供所有方法调用）"""
        try:
            conn.commit()
        finally:
            conn.close()
            self._lock.release()

    @contextmanager


    def _conn_ctx(self):
        """线程安全的数据库操作上下文管理器（主线程用）"""
        conn = self._get_connection()
        try:
            yield conn
        finally:
            self._close_conn(conn)


    def _get_connection_unlocked(self) -> sqlite3.Connection:
        """获取不带锁的数据库连接（供后台线程使用）"""
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn


    def _init_database(self):
        """初始化数据库表结构（整改 O1：启用 WAL）"""
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        cursor = conn.cursor()

        # 创建用户表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'evaluator')),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP,
                is_active BOOLEAN DEFAULT 1
            )
        ''')

        # 创建评估项目表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                organization TEXT NOT NULL,
                organization_code TEXT,
                address TEXT,
                contact_person TEXT,
                contact_phone TEXT,
                data_security_officer TEXT,
                personal_info_officer TEXT,
                organization_type TEXT,
                industry TEXT,
                operating_region TEXT,
                foreign_capital BOOLEAN,
                assessment_start_date DATE,
                assessment_end_date DATE,
                assessment_scope TEXT,
                assessment_type TEXT DEFAULT '自评估',
                involves_important_data INTEGER DEFAULT 0,
                involves_core_data INTEGER DEFAULT 0,
                involves_personal_info INTEGER DEFAULT 0,
                data_exit INTEGER DEFAULT 0,
                created_by INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                status TEXT DEFAULT 'draft',
                FOREIGN KEY (created_by) REFERENCES users(id)
            )
        ''')

        # 创建评估团队成员表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS assessment_team (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                department TEXT,
                position TEXT,
                role TEXT NOT NULL,
                task_allocation TEXT,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建业务系统表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS business_systems (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                description TEXT,
                data_types TEXT,
                user_scale TEXT,
                topology_image_path TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建数据分类分级表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS data_classification (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                data_name TEXT NOT NULL,
                data_category TEXT,
                data_level TEXT,
                data_volume TEXT,
                storage_location TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建数据处理活动表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS data_activities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                activity_type TEXT NOT NULL,
                activity_description TEXT,
                data_subject TEXT,
                data_content TEXT,
                processing_purpose TEXT,
                legal_basis TEXT,
                security_measures TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建安全防护措施表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_measures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                measure_type TEXT NOT NULL,
                measure_name TEXT NOT NULL,
                implementation_status TEXT,
                description TEXT,
                evaluation_date DATE,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建安全事件表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                incident_name TEXT NOT NULL,
                incident_date DATE,
                incident_content TEXT,
                incident_result TEXT,
                handling_measures TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建风险识别表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS risks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                risk_dimension TEXT NOT NULL,
                risk_category TEXT NOT NULL,
                risk_description TEXT NOT NULL,
                risk_source TEXT,
                affected_assets TEXT,
                current_measures TEXT,
                risk_type TEXT,
                related_activities TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                created_by INTEGER,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY (created_by) REFERENCES users(id)
            )
        ''')

        # 创建风险分析表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS risk_analysis (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                risk_id INTEGER NOT NULL UNIQUE,
                hazard_level INTEGER,
                likelihood INTEGER,
                risk_score REAL,
                risk_level TEXT,
                analysis_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                analyzed_by INTEGER,
                FOREIGN KEY (risk_id) REFERENCES risks(id) ON DELETE CASCADE,
                FOREIGN KEY (analyzed_by) REFERENCES users(id)
            )
        ''')

        # 创建风险处置建议表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS risk_disposal (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                risk_id INTEGER NOT NULL UNIQUE,
                disposal_measures TEXT NOT NULL,
                priority TEXT,
                responsible_person TEXT,
                deadline DATE,
                completion_status TEXT DEFAULT 'pending',
                completion_date DATE,
                residual_risk TEXT,
                recheck_level TEXT,
                FOREIGN KEY (risk_id) REFERENCES risks(id) ON DELETE CASCADE
            )
        ''')

        # 创建访谈记录表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS interviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                interview_date DATE NOT NULL,
                interviewee_name TEXT NOT NULL,
                interviewee_position TEXT,
                interview_dimension TEXT NOT NULL,
                interview_content TEXT NOT NULL,
                identified_risks TEXT,
                interviewer INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY (interviewer) REFERENCES users(id)
            )
        ''')

        # 创建操作日志表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS operation_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                operation_type TEXT NOT NULL,
                operation_module TEXT NOT NULL,
                operation_content TEXT,
                operation_result TEXT,
                ip_address TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        ''')

        # 创建报告历史表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS report_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                report_version TEXT NOT NULL,
                report_path TEXT NOT NULL,
                generated_by INTEGER,
                generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY (generated_by) REFERENCES users(id)
            )
        ''')

        # 创建系统配置表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS system_config (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                config_key TEXT UNIQUE NOT NULL,
                config_value TEXT NOT NULL,
                description TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # 创建访谈评估项表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS interview_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                item_code TEXT UNIQUE NOT NULL,
                major_category TEXT,
                sub_category TEXT,
                content TEXT,
                assessment_object TEXT,
                risk_description TEXT,
                solution TEXT
            )
        ''')

        # 创建访谈评估结果表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS interview_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                item_id INTEGER NOT NULL,
                        target_type TEXT DEFAULT '企业' CHECK (target_type IN ('企业', '业务系统', '个人信息')),
                result TEXT NOT NULL CHECK (result IN ('符合', '部分符合', '不符合', '不适用')),
                risk_level TEXT,
                notes TEXT,
                created_by INTEGER,
                updated_by INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY (item_id) REFERENCES interview_items(id),
                FOREIGN KEY (created_by) REFERENCES users(id),
                FOREIGN KEY (updated_by) REFERENCES users(id),
                UNIQUE(project_id, item_id)
            )
        ''')

        # 创建佐证材料表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS evidence_materials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                result_id INTEGER NOT NULL,
                file_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                file_size INTEGER,
                file_type TEXT,
                upload_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                uploaded_by INTEGER,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY (result_id) REFERENCES interview_results(id) ON DELETE CASCADE,
                FOREIGN KEY (uploaded_by) REFERENCES users(id)
            )
        ''')

        # 创建数据资产调研 - 结构化数据清单表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS data_asset_structured (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                app_system TEXT,
                database_name TEXT,
                table_name TEXT,
                field_name TEXT,
                field_description TEXT,
                data_volume TEXT,
                data_owner TEXT,
                data_user TEXT,
                data_manager TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建数据资产调研 - 非结构化数据清单表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS data_asset_unstructured (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                file_path TEXT,
                file_name TEXT NOT NULL,
                file_description TEXT,
                file_format TEXT,
                file_volume TEXT,
                file_owner TEXT,
                file_user TEXT,
                file_manager TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建数据资产调研 - 业务信息映射清单表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS data_asset_business_mapping (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                business_category TEXT,
                business_line TEXT,
                business_activity TEXT,
                business_info_name TEXT,
                structured_mapping TEXT,
                unstructured_mapping TEXT,
                data_item_description TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建数据资产调研 - 数据赋值清单表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS data_asset_assignment (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                data_code TEXT,
                data_name TEXT NOT NULL,
                data_owner TEXT,
                location TEXT,
                data_scale_count TEXT,
                data_scale_capacity TEXT,
                security_level TEXT,
                importance_level TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建数据资产调研 - 数据处理活动场景清单表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS data_asset_processing_scene (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                scene_code TEXT,
                business_line TEXT,
                business_activity TEXT,
                subject TEXT,
                environment TEXT,
                data_processing_activity TEXT,
                business_flow_description TEXT,
                business_info_name TEXT,
                dataset_description TEXT,
                involved_systems TEXT,
                lifecycle_description TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建数据资产调研 - 应用系统数据流向清单表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS data_asset_flow (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                scene_code TEXT,
                business_info_name TEXT,
                dataset_description TEXT,
                data_source TEXT,
                data_destination TEXT,
                data_structure TEXT,
                exchange_protocol TEXT,
                exchange_interface TEXT,
                exchange_type TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建数据流图布局表（手工拖拽编辑画布，7.4）
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS data_flow_diagrams (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL UNIQUE,
                title TEXT,
                nodes_json TEXT NOT NULL,
                edges_json TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建数据资产调研 - 已有安全措施清单表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS data_asset_security_measures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                measure_code TEXT,
                measure_name TEXT NOT NULL,
                measure_description TEXT,
                related_scene TEXT,
                measure_type TEXT,
                measure_effectiveness TEXT,
                evaluation_status TEXT,
                rectification_status TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # 创建技术核查结果表（层次A P1：配置基线核查 / 账号权限分析；自动判定仅为草稿，
        # 需评估员人工复核 review_status=confirmed 后方可作为评估依据）
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS tech_check_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                check_type TEXT NOT NULL DEFAULT 'unknown',
                source_type TEXT NOT NULL DEFAULT 'manual_import',
                file_name TEXT NOT NULL,
                file_hash TEXT,
                rule_set_names TEXT,
                rule_set_version TEXT,
                summary TEXT,
                item_verdicts TEXT,
                findings TEXT,
                file_error TEXT,
                review_status TEXT NOT NULL DEFAULT 'pending_review' CHECK (review_status IN ('pending_review', 'confirmed', 'rejected')),
                reviewed_by INTEGER,
                reviewed_at TIMESTAMP,
                created_by INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY (created_by) REFERENCES users(id)
            )
        ''')

        # 创建索引以优化查询性能
        # projects表的索引
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_projects_created_by ON projects(created_by)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_projects_status ON projects(status)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_projects_created_at ON projects(created_at)')

        # interview_results表的索引
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_interview_results_project_id ON interview_results(project_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_interview_results_item_id ON interview_results(item_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_interview_results_result ON interview_results(result)')

        # interview_items表的索引
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_interview_items_major_category ON interview_items(major_category)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_interview_items_sub_category ON interview_items(sub_category)')

        # evidence_materials表的索引
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_evidence_materials_result_id ON evidence_materials(result_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_evidence_materials_project_id ON evidence_materials(project_id)')

        # tech_check_results表的索引
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_tech_check_results_project_id ON tech_check_results(project_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_tech_check_results_review_status ON tech_check_results(review_status)')

        # risks表的索引
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_risks_project_id ON risks(project_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_risks_dimension ON risks(risk_dimension)')

        # operation_logs表的索引
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_operation_logs_user_id ON operation_logs(user_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_operation_logs_created_at ON operation_logs(created_at)')

        conn.commit()
        conn.close()

        # 升级表结构（添加新字段）
        self._upgrade_database_schema()

        # 自动导入默认访谈评估项数据
        self._import_default_interview_items()


    def _import_default_interview_items(self):
        """导入/升级默认访谈评估项数据。

        触发条件（任一）：
        1. interview_items 表为空（首次启动）→ 全量插入；
        2. 题库版本标记 != CURRENT_BANK_VERSION → 按 item_code UPDATE-or-INSERT
           增量更新（保留既有 id 与访谈结果外键关联）。
        单连接内完成版本检查 + 增量写入 + 标记更新，避免与迁移事务互锁。
        """
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        try:
            cursor.execute("SELECT COUNT(*) as cnt FROM interview_items")
            count = cursor.fetchone()['cnt']
            cursor.execute(
                "SELECT config_value FROM system_config WHERE config_key = 'interview_bank_version'"
            )
            _row = cursor.fetchone()
            bank_ver = _row['config_value'] if _row else None
            if count > 0 and bank_ver == CURRENT_BANK_VERSION:
                conn.close()
                return  # 数据存在且题库版本一致，无需导入
        except Exception:
            # system_config 不存在等异常：按首次导入处理
            count = 0
            bank_ver = None

        # 尝试从打包资源或本地文件加载
        json_path = None
        if getattr(sys, 'frozen', False):
            # PyInstaller 打包环境：数据文件解压到临时目录
            if hasattr(sys, '_MEIPASS'):
                candidate = os.path.join(sys._MEIPASS, 'interview_items_from_markdown.json')
                if os.path.exists(candidate):
                    json_path = candidate
            # 同时检查 exe 所在目录（便携版可能手动放置了数据文件）
            if not json_path:
                base_dir = os.path.dirname(sys.executable)
                candidate = os.path.join(base_dir, 'interview_items_from_markdown.json')
                if os.path.exists(candidate):
                    json_path = candidate
        else:
            # 开发环境（O6：复用 _get_base_dir，上溯至项目根）
            candidate = os.path.join(_get_base_dir(), 'interview_items_from_markdown.json')
            if os.path.exists(candidate):
                json_path = candidate

        if json_path and os.path.exists(json_path):
            try:
                import json
                with open(json_path, 'r', encoding='utf-8') as f:
                    items = json.load(f)

                imported_count = 0
                for item in items:
                    try:
                        cursor.execute('''
                            INSERT INTO interview_items
                            (item_code, major_category, sub_category, content,
                             assessment_object, risk_description, solution)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(item_code) DO UPDATE SET
                                major_category = excluded.major_category,
                                sub_category = excluded.sub_category,
                                content = excluded.content,
                                assessment_object = excluded.assessment_object,
                                risk_description = excluded.risk_description,
                                solution = excluded.solution
                        ''', (
                            item.get('ID'),
                            item.get('评估大项'),
                            item.get('评估分项'),
                            item.get('评估内容'),
                            item.get('评估对象'),
                            item.get('评价指标风险说明'),
                            item.get('解决建议')
                        ))
                        imported_count += 1
                    except Exception:
                        continue

                # 仅在确有导入/更新时写入版本标记
                if imported_count > 0:
                    cursor.execute(
                        "INSERT INTO system_config (config_key, config_value, description) "
                        "VALUES ('interview_bank_version', ?, '访谈题库版本号') "
                        "ON CONFLICT(config_key) DO UPDATE SET config_value = excluded.config_value",
                        (CURRENT_BANK_VERSION,)
                    )
                conn.commit()
            except Exception:
                pass  # 导入失败不影响程序启动
        conn.close()


    def _upgrade_database_schema(self):
        # 整改 O17：schema 迁移前自动备份（24 小时内最多一次，滚动保留 3 份）
        try:
            self._pre_upgrade_backup()
        except Exception as e:
            logger.warning("迁移前备份失败（继续迁移）：%s", e)
        """升级数据库表结构（添加新字段）"""
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        cursor = conn.cursor()

        # 获取所有表的信息
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = cursor.fetchall()
        table_names = [t['name'] for t in tables]

        # 扩展业务系统表 - 添加更多字段
        if 'business_systems' in table_names:
            try:
                cursor.execute("ALTER TABLE business_systems ADD COLUMN system_type TEXT")
            except sqlite3.OperationalError:
                pass  # 字段已存在
            try:
                cursor.execute("ALTER TABLE business_systems ADD COLUMN business_function TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE business_systems ADD COLUMN deployment_mode TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE business_systems ADD COLUMN network_environment TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE business_systems ADD COLUMN security_level TEXT")
            except sqlite3.OperationalError:
                pass

        # 扩展数据分类分级表 - 添加更多字段
        if 'data_classification' in table_names:
            try:
                cursor.execute("ALTER TABLE data_classification ADD COLUMN data_type TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_classification ADD COLUMN involved_business TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_classification ADD COLUMN involved_system TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_classification ADD COLUMN processing_activities TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_classification ADD COLUMN data_subject TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_classification ADD COLUMN collection_method TEXT")
            except sqlite3.OperationalError:
                pass

        # 扩展数据处理活动表 - 添加更多字段
        if 'data_activities' in table_names:
            try:
                cursor.execute("ALTER TABLE data_activities ADD COLUMN involved_data_types TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_activities ADD COLUMN involved_systems TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_activities ADD COLUMN is_important_data BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_activities ADD COLUMN is_personal_info BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_activities ADD COLUMN third_party_info TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_activities ADD COLUMN cross_border BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_activities ADD COLUMN automation_decision BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass

        # 扩展安全防护措施表 - 添加更多字段
        if 'security_measures' in table_names:
            try:
                cursor.execute("ALTER TABLE security_measures ADD COLUMN measure_category TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_measures ADD COLUMN implementation_scope TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_measures ADD COLUMN effectiveness_evaluation TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_measures ADD COLUMN responsible_dept TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_measures ADD COLUMN maintenance_cycle TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_measures ADD COLUMN last_evaluation_date DATE")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_measures ADD COLUMN related_system TEXT")
            except sqlite3.OperationalError:
                pass

        # 扩展安全事件表 - 添加更多字段
        if 'security_incidents' in table_names:
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN incident_type TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN incident_level TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN discovery_date DATE")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN affected_data_types TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN affected_systems TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN data_volume_affected TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN is_personal_info_involved BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN is_important_data_involved BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN notification_status TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN regulatory_reporting TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN root_cause TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE security_incidents ADD COLUMN lessons_learned TEXT")
            except sqlite3.OperationalError:
                pass

        # 扩展评估项目表 - 添加更多字段
        if 'projects' in table_names:
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN registered_capital TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN equity_structure TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN main_business TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN employee_scale TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN has_security_org BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN security_org_type TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN has_security_system BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN has_security_staff BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN has_security_training BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN has_emergency_plan BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN has_emergency_drill BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN has_risk_assessment_history BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE projects ADD COLUMN has_security_audit BOOLEAN DEFAULT 0")
            except sqlite3.OperationalError:
                pass

        # 扩展访谈评估结果表 - 添加 target_type 字段
        if 'interview_results' in table_names:
            try:
                cursor.execute("ALTER TABLE interview_results ADD COLUMN target_type TEXT DEFAULT '企业'")
            except sqlite3.OperationalError:
                pass  # 字段已存在

        # 评估对象扩展三层面（企业/业务系统/个人信息，P5）：存量表 CHECK 仅两值，
        # SQLite 无法修改 CHECK 约束，需检测后安全重建表（数据保留）
        if 'interview_results' in table_names:
            cursor.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='interview_results'"
            )
            _ir_sql = cursor.fetchone()
            if _ir_sql and _ir_sql['sql'] and '业务系统' not in _ir_sql['sql']:
                conn.commit()  # 确保无未提交事务，使 PRAGMA foreign_keys=OFF 生效
                cursor.execute("PRAGMA foreign_keys = OFF")
                # 自愈：上次迁移中断可能残留空表，重建前先清理
                cursor.execute("DROP TABLE IF EXISTS interview_results_new")
                cursor.execute('''
                    CREATE TABLE interview_results_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        project_id INTEGER NOT NULL,
                        item_id INTEGER NOT NULL,
                        target_type TEXT DEFAULT '企业' CHECK (target_type IN ('企业', '业务系统', '个人信息')),
                        result TEXT NOT NULL CHECK (result IN ('符合', '部分符合', '不符合', '不适用')),
                        risk_level TEXT,
                        notes TEXT,
                        created_by INTEGER,
                        updated_by INTEGER,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
                        FOREIGN KEY (item_id) REFERENCES interview_items(id),
                        FOREIGN KEY (created_by) REFERENCES users(id),
                        FOREIGN KEY (updated_by) REFERENCES users(id),
                        UNIQUE(project_id, item_id)
                    )
                ''')
                # 按列名复制：存量表 target_type 由 ALTER TABLE 追加在表尾，
                # 与新表列顺序不一致，SELECT * 位置复制会错位触发 CHECK 失败
                cursor.execute('''
                    INSERT INTO interview_results_new
                        (id, project_id, item_id, target_type, result, risk_level, notes,
                         created_by, updated_by, created_at, updated_at)
                    SELECT id, project_id, item_id,
                           COALESCE(target_type, '企业'), result, risk_level, notes,
                           created_by, updated_by, created_at, updated_at
                    FROM interview_results
                ''')
                cursor.execute("DROP TABLE interview_results")
                cursor.execute("ALTER TABLE interview_results_new RENAME TO interview_results")
                conn.commit()
                cursor.execute("PRAGMA foreign_keys = ON")
                logger.info("评估对象已扩展：企业/业务系统/个人信息（三层面）")

        # v2.1 标准合规改造（GB/T 45577-2025 对齐）
        if 'risks' in table_names:
            # 风险源清单/风险清单字段（表 1/表 5 对齐）：风险类型、涉及的数据处理活动
            try:
                cursor.execute("ALTER TABLE risks ADD COLUMN risk_type TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE risks ADD COLUMN related_activities TEXT")
            except sqlite3.OperationalError:
                pass

        if 'risk_disposal' in table_names:
            # 残余风险分析与复评（10.3）
            try:
                cursor.execute("ALTER TABLE risk_disposal ADD COLUMN residual_risk TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE risk_disposal ADD COLUMN recheck_level TEXT")
            except sqlite3.OperationalError:
                pass

        if 'data_asset_security_measures' in table_names:
            # 已开展的测评/认证情况与整改情况（7.5 a)）
            try:
                cursor.execute("ALTER TABLE data_asset_security_measures ADD COLUMN evaluation_status TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                cursor.execute("ALTER TABLE data_asset_security_measures ADD COLUMN rectification_status TEXT")
            except sqlite3.OperationalError:
                pass

        if 'projects' in table_names:
            # 评估适用情形判定（5.4）：评估类型 + 重要数据/核心数据/个人信息/出境标记
            for col_def in (
                "ALTER TABLE projects ADD COLUMN assessment_type TEXT DEFAULT '自评估'",
                "ALTER TABLE projects ADD COLUMN involves_important_data INTEGER DEFAULT 0",
                "ALTER TABLE projects ADD COLUMN involves_core_data INTEGER DEFAULT 0",
                "ALTER TABLE projects ADD COLUMN involves_personal_info INTEGER DEFAULT 0",
                "ALTER TABLE projects ADD COLUMN data_exit INTEGER DEFAULT 0",
            ):
                try:
                    cursor.execute(col_def)
                except sqlite3.OperationalError:
                    pass

        # 佐证材料自动核查结果（A6：上传后解析引擎自动判定摘要，JSON 文本；NULL=未核查）
        if 'evidence_materials' in table_names:
            try:
                cursor.execute("ALTER TABLE evidence_materials ADD COLUMN auto_check TEXT")
            except sqlite3.OperationalError:
                pass

        # 用户表增加首次登录强制改密标记（P2 用户管理闭环）
        if 'users' in table_names:
            column_added = False
            try:
                cursor.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER DEFAULT 0")
                column_added = True
            except sqlite3.OperationalError:
                pass  # 字段已存在
            if column_added:
                # 存量用户无法核实旧密码是否满足复杂度要求，统一要求下次登录时修改
                cursor.execute("UPDATE users SET must_change_password = 1")

        # ---- O15：操作日志哈希链列（防篡改，幂等补列）----
        for col_def in (
            "ALTER TABLE operation_logs ADD COLUMN prev_hash TEXT",
            "ALTER TABLE operation_logs ADD COLUMN self_hash TEXT",
        ):
            try:
                cursor.execute(col_def)
            except sqlite3.OperationalError:
                pass  # 列已存在

        # ---- 优化 O11：登录失败锁定列（幂等补列）----
        for col_def in (
            "ALTER TABLE users ADD COLUMN failed_attempts INTEGER DEFAULT 0",
            "ALTER TABLE users ADD COLUMN locked_until TIMESTAMP",
        ):
            try:
                cursor.execute(col_def)
            except sqlite3.OperationalError:
                pass  # 列已存在

        # ---- 深度演进 D15/D16/D10：NVD 规范化列/KEV 标记/任务探测级别（存量库幂等补列）----
        for col_def in (
            "ALTER TABLE nvd_cves ADD COLUMN products TEXT",
            "ALTER TABLE nvd_cves ADD COLUMN version_ranges TEXT",
            "ALTER TABLE nvd_cves ADD COLUMN kev INTEGER DEFAULT 0",
            "ALTER TABLE layerb_scan_tasks ADD COLUMN probe_level TEXT DEFAULT 'standard'",
        ):
            try:
                cursor.execute(col_def)
            except sqlite3.OperationalError:
                pass  # 列已存在

        # ---- 缺失功能补齐（go-vs-py A1/A2/A3/A5）：新能力表（幂等）----
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS evidence_imports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                source_file TEXT NOT NULL,
                schema_version TEXT,
                producer_product TEXT,
                producer_version TEXT,
                generated_at TEXT,
                findings_count INTEGER DEFAULT 0,
                assets_count INTEGER DEFAULT 0,
                skipped_count INTEGER DEFAULT 0,
                confirmed_count INTEGER DEFAULT 0,
                rejected_count INTEGER DEFAULT 0,
                raw_path TEXT,
                assets_json TEXT,
                created_by INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS evidence_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                import_id INTEGER,
                project_id INTEGER NOT NULL,
                source_type TEXT NOT NULL DEFAULT 'toolbox',
                category TEXT,
                rule_id TEXT,
                item_code TEXT,
                target_text TEXT,
                verdict TEXT,
                severity TEXT,
                title TEXT NOT NULL,
                evidence_summary TEXT,
                samples TEXT,
                asset_payload TEXT,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','confirmed','rejected')),
                risk_id INTEGER,
                reviewed_by INTEGER,
                reviewed_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (import_id) REFERENCES evidence_imports(id) ON DELETE CASCADE,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS layerb_whitelist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                rule_type TEXT NOT NULL CHECK (rule_type IN ('ip','cidr','port')),
                pattern TEXT NOT NULL,
                note TEXT,
                hit_count INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS layerb_scan_tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                targets TEXT NOT NULL,
                ports TEXT,
                scope TEXT,
                authorization_ref TEXT NOT NULL,
                probe_level TEXT DEFAULT 'standard',
                status TEXT DEFAULT 'running',
                hosts_found INTEGER DEFAULT 0,
                findings_count INTEGER DEFAULT 0,
                suppressed_count INTEGER DEFAULT 0,
                duration_ms INTEGER DEFAULT 0,
                created_by INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS nvd_cves (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT UNIQUE NOT NULL,
                description TEXT,
                published TEXT,
                last_modified TEXT,
                cvss_score REAL,
                cpes TEXT,
                refs TEXT,
                products TEXT,
                version_ranges TEXT,
                kev INTEGER DEFAULT 0,
                imported_by INTEGER,
                imported_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # ------------------------------------------------------------
        # 移植批次：数据库核查凭据（N1/N2）、项目快照（N9）、
        # 白名单扩展（N7：url/regex）
        # ------------------------------------------------------------
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS db_credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                label TEXT NOT NULL,
                kind TEXT NOT NULL CHECK (kind IN ('mysql','pg','redis')),
                host TEXT NOT NULL,
                port INTEGER,
                username TEXT,
                password_enc TEXT,
                db_name TEXT,
                use_tls INTEGER DEFAULT 0,
                note TEXT,
                created_by INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS db_probe_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                credential_id INTEGER,
                kind TEXT,
                host TEXT,
                port INTEGER,
                status TEXT DEFAULT 'running',
                findings_count INTEGER DEFAULT 0,
                tables_scanned INTEGER DEFAULT 0,
                fields_scanned INTEGER DEFAULT 0,
                error TEXT,
                authorization_ref TEXT,
                created_by INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS assessment_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                label TEXT,
                payload TEXT NOT NULL,
                checksum TEXT,
                created_by INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS tool_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER,
                tool TEXT NOT NULL,
                title TEXT,
                session TEXT DEFAULT 'temp',
                targets TEXT,
                params TEXT,
                authorization TEXT,
                operator TEXT,
                findings_count INTEGER DEFAULT 0,
                severity_counts TEXT,
                duration_ms INTEGER DEFAULT 0,
                status TEXT DEFAULT 'success',
                result_path TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_tool_runs_created '
                       'ON tool_runs(created_at)')

        # N7：白名单 CHECK 约束需重建表才能从 ip/cidr/port 扩展到 url/regex
        try:
            cursor.execute("SELECT sql FROM sqlite_master WHERE name='layerb_whitelist'")
            row = cursor.fetchone()
            ddl = (row[0] if row else "") or ""
            if "'url'" not in ddl:
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS layerb_whitelist_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        project_id INTEGER NOT NULL,
                        rule_type TEXT NOT NULL
                            CHECK (rule_type IN ('ip','cidr','port','url','regex')),
                        pattern TEXT NOT NULL,
                        note TEXT,
                        hit_count INTEGER DEFAULT 0,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
                    )
                ''')
                cursor.execute('''
                    INSERT OR IGNORE INTO layerb_whitelist_new
                        (id, project_id, rule_type, pattern, note, hit_count, created_at)
                    SELECT id, project_id, rule_type, pattern, note, hit_count, created_at
                    FROM layerb_whitelist
                ''')
                cursor.execute('DROP TABLE layerb_whitelist')
                cursor.execute('ALTER TABLE layerb_whitelist_new RENAME TO layerb_whitelist')
        except sqlite3.Error as e:
            logger.warning("layerb_whitelist 扩展迁移失败: %s", e)

        # C：白名单有效期与启用开关（增量列，兼容旧库）
        try:
            cols = {r[1] for r in cursor.execute(
                "PRAGMA table_info(layerb_whitelist)").fetchall()}
            for col, ddl in (("effective_from", "TEXT"),
                             ("effective_to", "TEXT"),
                             ("enabled", "INTEGER DEFAULT 1")):
                if col not in cols:
                    cursor.execute(
                        f"ALTER TABLE layerb_whitelist ADD COLUMN {col} {ddl}")
        except sqlite3.Error as e:
            logger.warning("白名单有效期列迁移失败: %s", e)

        conn.commit()
        conn.close()
        logger.info("数据库表结构升级完成")


    def _pre_upgrade_backup(self):
        """O17：迁移前备份（.preupgrade.<ts>，24h 内最多一次，滚动保留 3 份）

        仅当库内已有数据（users 表非空）时备份；备份位于库文件同目录 backups/。

        Returns:
            Optional[str]: 备份文件路径；全新库/无数据不备份返回 None
        """
        import glob as _glob
        import shutil as _shutil
        if not os.path.isfile(self.db_path) or os.path.getsize(self.db_path) == 0:
            return None
        try:
            conn = sqlite3.connect(self.db_path)
            has_data = conn.execute(
                "SELECT COUNT(*) FROM users").fetchone()[0] > 0
            conn.close()
        except sqlite3.OperationalError:
            has_data = False
        if not has_data:
            return None
        backup_dir = os.path.join(os.path.dirname(self.db_path), "backups")
        os.makedirs(backup_dir, exist_ok=True)
        existing = _glob.glob(os.path.join(backup_dir, "*.preupgrade.*"))
        if existing:
            latest_mtime = max(os.path.getmtime(p) for p in existing)
            if time.time() - latest_mtime < 86400:
                return existing[-1]  # 24 小时内已有迁移前备份，跳过
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(
            backup_dir, f"{os.path.basename(self.db_path)}.preupgrade.{ts}")
        _shutil.copy2(self.db_path, path)
        old_backups = sorted(existing + [path], key=os.path.getmtime)
        for old in old_backups[:-3]:
            try:
                os.remove(old)
            except OSError:
                pass
        logger.info("迁移前备份完成：%s", path)
        return path


    def backup_database(self, backup_path: str, encrypt: bool = True):
        """备份数据库（R7 Backup API 页一致性 + O12 默认加密留存）

        Args:
            backup_path: 备份文件路径
            encrypt: True 时以证据加密 V2 通道加密备份（防明文整库泄露）

        Returns:
            dict: {path, encrypted}
        """
        tmp_plain = backup_path + ".plain.tmp"
        src = sqlite3.connect(self.db_path)
        try:
            dst = sqlite3.connect(tmp_plain)
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()

        if not encrypt:
            os.replace(tmp_plain, backup_path)
            self._restrict_file_acl(backup_path)
            return {"path": backup_path, "encrypted": False}

        try:
            from utils import EvidenceFileUtil
            EvidenceFileUtil.encrypt_file_to(tmp_plain, backup_path)
            os.remove(tmp_plain)
            self._restrict_file_acl(backup_path)
            return {"path": backup_path, "encrypted": True}
        except Exception as e:
            # 加密失败降级为明文备份（保留可用性），告警并收敛权限
            logger.warning("备份加密失败，降级为明文备份：%s", e)
            os.replace(tmp_plain, backup_path)
            self._restrict_file_acl(backup_path)
            return {"path": backup_path, "encrypted": False}

    @staticmethod


    def _restrict_file_acl(path: str):
        """O14：尽力将文件限制为仅当前用户可读（复用证据密钥文件的 ACL 策略）"""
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


    def restore_database(self, backup_path: str):
        """恢复数据库（R7 完整性校验 + 原子替换；O12 兼容加密备份）

        Raises:
            ValueError: 备份文件不存在 / 非 SQLite 文件 / 完整性校验失败

        Args:
            backup_path: 备份文件路径（支持 O12 加密备份与历史明文备份）
        """
        import shutil

        if not os.path.isfile(backup_path):
            raise ValueError(f"备份文件不存在: {backup_path}")

        plain_path = backup_path
        dec_tmp = None
        with open(backup_path, "rb") as fh:
            head = fh.read(16)
        if head.startswith(b"DSRA-ENC2:") or head.startswith(b"DSRA-ENC1:"):
            # O12：加密备份 → 解密到临时明文后按明文流程校验
            try:
                from utils import EvidenceFileUtil
                with open(backup_path, "rb") as fh:
                    plain = EvidenceFileUtil.decrypt_payload(fh.read())
            except ValueError as e:
                raise ValueError(f"备份文件解密失败（密钥不匹配或文件损坏）：{e}")
            dec_tmp = backup_path + ".dec.tmp"
            with open(dec_tmp, "wb") as fh:
                fh.write(plain)
            plain_path = dec_tmp
        elif head != b"SQLite format 3\x00":
            raise ValueError("所选文件不是有效的 SQLite 数据库备份文件")

        # 先拷到临时文件做完整性校验，通过后原子替换（避免直接覆盖正式库）
        tmp_path = f"{self.db_path}.restore.tmp"
        shutil.copy2(plain_path, tmp_path)
        try:
            chk = sqlite3.connect(tmp_path)
            try:
                row = chk.execute("PRAGMA integrity_check").fetchone()
                if not row or row[0] != "ok":
                    raise ValueError(f"备份完整性校验失败: {row[0] if row else '无法读取'}")
            finally:
                chk.close()

            # 恢复前自动备份当前数据库（O12：同样加密留存）
            current_backup = f"{self.db_path}.backup.{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            self.backup_database(current_backup)

            os.replace(tmp_path, self.db_path)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            if dec_tmp and os.path.exists(dec_tmp):
                try:
                    os.remove(dec_tmp)
                except OSError:
                    pass
        return True


    def auto_backup_if_needed(self, interval_days: int = 1,
                              keep: int = 5) -> Optional[str]:
        """O18：启动时若距最近自动备份超过 interval_days 天则备份（滚动保留 keep 份）

        备份经 O12 通道加密留存于 backups/ 目录。

        Returns:
            Optional[str]: 本次备份路径；未到间隔返回 None
        """
        import glob as _glob
        backup_dir = os.path.join(os.path.dirname(self.db_path), "backups")
        os.makedirs(backup_dir, exist_ok=True)
        existing = _glob.glob(os.path.join(backup_dir, "*.auto.*"))
        if existing:
            latest = max(os.path.getmtime(p) for p in existing)
            if time.time() - latest < interval_days * 86400:
                return None
        path = os.path.join(
            backup_dir,
            f"dsra.auto.{datetime.now().strftime('%Y%m%d_%H%M%S')}.db")
        result = self.backup_database(path)  # O12：默认加密
        old_backups = sorted(existing + [path], key=os.path.getmtime)
        for old in old_backups[:-keep]:
            try:
                os.remove(old)
            except OSError:
                pass
        logger.info("自动备份完成：%s（加密=%s）",
                    path, result.get("encrypted") if isinstance(result, dict) else True)
        return path


    def cleanup_temp_files(self, days_old: int = 7):
        """清理 evidence 目录中数据库不再引用的孤儿文件（整改 R4）

        仅当文件早于 days_old 天且未被 evidence_materials 引用时才删除；
        被引用的历史证据文件永不清理。

        Args:
            days_old: 孤儿判定时限，默认7天
        """
        import os
        import time

        # 清理证据材料文件夹中的孤立文件
        evidence_dir = os.path.join(os.path.dirname(self.db_path), "evidence")
        if os.path.exists(evidence_dir):
            cutoff_time = time.time() - (days_old * 86400)  # days_old * 24 * 60 * 60
            cleaned_count = 0
            kept_count = 0

            for filename in os.listdir(evidence_dir):
                filepath = os.path.join(evidence_dir, filename)
                if os.path.isfile(filepath):
                    file_mtime = os.path.getmtime(filepath)
                    if file_mtime < cutoff_time:
                        # 整改 R4：仅删除数据库不再引用的孤儿文件。
                        # 旧条件 `count == 0 or file_mtime < cutoff_time` 在本分支内恒真，
                        # 会误删仍被 evidence_materials 引用的历史证据文件（数据丢失）。
                        with self._conn_ctx() as conn:
                            cursor = conn.cursor()
                            cursor.execute('''
                                SELECT COUNT(*) FROM evidence_materials
                                WHERE file_path = ?
                            ''', (filepath,))
                            count = cursor.fetchone()[0]

                        if count == 0:
                            try:
                                os.remove(filepath)
                                cleaned_count += 1
                            except Exception as e:
                                logger.warning("删除孤儿文件失败 %s: %s", filepath, e)
                        else:
                            kept_count += 1

            if cleaned_count > 0:
                logger.info("已清理 %d 个孤儿文件", cleaned_count)

        # 整改 B1：返回统计供 UI 展示（removed/kept）
        return {"removed": cleaned_count, "kept": kept_count}


    def get_risk_level(self, hazard_level: int, likelihood: int) -> str:
        """计算风险等级（统一委托 risk_engine，乘积法 1-25 分制）

        Args:
            hazard_level: 危害程度 (1-5)
            likelihood: 发生可能性 (1-5)

        Returns:
            风险等级（high/medium/low）
        """
        from risk_engine import get_risk_level as _engine_get_risk_level
        return _engine_get_risk_level(hazard_level, likelihood)


    def calculate_risk_score(self, hazard_level: int, likelihood: int) -> int:
        """计算风险得分（统一委托 risk_engine，乘积法 1-25 分制）

        Args:
            hazard_level: 危害程度 (1-5)
            likelihood: 发生可能性 (1-5)

        Returns:
            风险得分 (1-25)
        """
        from risk_engine import calculate_risk_score as _engine_calculate_score
        return _engine_calculate_score(hazard_level, likelihood)


    def db_status(self) -> Dict[str, Any]:
        """数据库运行状态概览（仪表盘/系统页展示用）"""
        size = 0
        try:
            size = os.path.getsize(self.db_path)
        except OSError:
            pass
        with self._conn_ctx() as conn:
            projects = conn.execute("SELECT COUNT(*) AS c FROM projects").fetchone()["c"]
            users = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
            items = conn.execute("SELECT COUNT(*) AS c FROM interview_items").fetchone()["c"]
        return {
            "status": "正常",
            "size": size,
            "projects": projects,
            "users": users,
            "interview_items": items,
        }


    @staticmethod
    def _remove_file_quiet(path):
        """静默删除落盘文件（文件缺失/被占用仅告警，不抛出）"""
        if not path:
            return
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError as e:
            logger.warning("证据文件删除失败 %s: %s", path, e)

    # ------------------------------------------------------------------
    # 报告历史（缺失补齐 A5）
    # ------------------------------------------------------------------


    def delete_project(self, project_id: int) -> bool:
        """删除项目（整改 R6：级联删除的同时清理磁盘证据文件）

        Args:
            project_id: 项目ID

        Returns:
            bool: 删除是否成功
        """
        try:
            with self._conn_ctx() as conn:
                file_rows = conn.execute(
                    "SELECT file_path FROM evidence_materials WHERE project_id = ?",
                    (project_id,),
                ).fetchall()
                cursor = conn.cursor()

                cursor.execute("DELETE FROM projects WHERE id = ?", (project_id,))
                deleted = cursor.rowcount > 0
        except Exception as e:
            logger.error("删除项目失败: %s", e)
            return False
        if deleted:
            for row in file_rows:
                self._remove_file_quiet(row["file_path"])
        return deleted
