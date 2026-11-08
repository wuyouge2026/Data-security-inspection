"""
单机版数据安全风险评估软件 - 数据库管理模块
"""

import sqlite3
import os
import sys
import threading
from datetime import datetime
from contextlib import contextmanager
import json
from typing import List, Dict, Any, Optional
from config import DB_NAME

def _get_base_dir():
    """获取程序运行目录（兼容 PyInstaller 打包）"""
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    else:
        return os.path.dirname(os.path.abspath(__file__))

class DatabaseManager:
    """数据库管理类（线程安全版）"""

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

    def _ensure_data_dir(self):
        """确保数据目录存在"""
        data_dir = os.path.dirname(self.db_path)
        if not os.path.exists(data_dir):
            os.makedirs(data_dir)

    def _get_connection(self) -> sqlite3.Connection:
        """获取数据库连接（线程安全，自动管理锁）"""
        self._lock.acquire()
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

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

    def get_interview_items_unlocked(self, major_category: str = None) -> List[Dict]:
        """获取访谈评估项（后台线程用，不带锁）"""
        conn = self._get_connection_unlocked()
        try:
            cursor = conn.cursor()
            if major_category:
                cursor.execute(
                    "SELECT * FROM interview_items WHERE major_category = ? ORDER BY item_code",
                    (major_category,)
                )
            else:
                cursor.execute("SELECT * FROM interview_items ORDER BY item_code")
            return [dict(row) for row in cursor.fetchall()]
        finally:
            conn.close()

    def get_interview_results_unlocked(self, project_id: int, major_category: str = None) -> List[Dict]:
        """获取访谈评估结果（后台线程用，不带锁）"""
        conn = self._get_connection_unlocked()
        try:
            cursor = conn.cursor()
            if major_category:
                cursor.execute('''
                    SELECT r.*, i.item_code, i.major_category, i.sub_category,
                           i.content, i.assessment_object,
                           i.risk_description, i.solution
                    FROM interview_results r
                    JOIN interview_items i ON r.item_id = i.id
                    WHERE r.project_id = ? AND i.major_category = ?
                    ORDER BY i.major_category, i.sub_category, i.item_code
                ''', (project_id, major_category))
            else:
                cursor.execute('''
                    SELECT r.*, i.item_code, i.major_category, i.sub_category,
                           i.content, i.assessment_object,
                           i.risk_description, i.solution
                    FROM interview_results r
                    JOIN interview_items i ON r.item_id = i.id
                    WHERE r.project_id = ?
                    ORDER BY i.major_category, i.sub_category, i.item_code
                ''', (project_id,))
            return [dict(row) for row in cursor.fetchall()]
        finally:
            conn.close()

    def _init_database(self):
        """初始化数据库表结构"""
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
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
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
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
        """自动导入默认访谈评估项数据（如果表中为空）"""
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        try:
            cursor.execute("SELECT COUNT(*) as cnt FROM interview_items")
            count = cursor.fetchone()['cnt']
            if count > 0:
                return  # 已有数据，无需导入
        except Exception:
            conn.close()
            return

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
            # 开发环境
            candidate = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'interview_items_from_markdown.json')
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
                            INSERT OR REPLACE INTO interview_items
                            (item_code, major_category, sub_category, content,
                             assessment_object, risk_description, solution)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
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

                conn.commit()
            except Exception:
                pass  # 导入失败不影响程序启动
        conn.close()

    def _upgrade_database_schema(self):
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
                cursor.execute("INSERT INTO interview_results_new SELECT * FROM interview_results")
                cursor.execute("DROP TABLE interview_results")
                cursor.execute("ALTER TABLE interview_results_new RENAME TO interview_results")
                conn.commit()
                cursor.execute("PRAGMA foreign_keys = ON")
                print("[OK] 评估对象已扩展：企业/业务系统/个人信息（三层面）")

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

        conn.commit()
        conn.close()
        print("[OK] 数据库表结构升级完成")

    def create_default_admin(self, username: str = "admin", password: str = "admin123"):
        """创建默认管理员账户

        Args:
            username: 管理员用户名，默认 "admin"
            password: 管理员密码，默认 "admin123"
        """
        from utils import PasswordUtil

        # 使用 bcrypt 进行密码哈希
        password_hash = PasswordUtil.hash_password(password)

        conn = self._get_connection()
        cursor = conn.cursor()

        try:
            cursor.execute('''
                INSERT INTO users (username, password_hash, role, must_change_password)
                VALUES (?, ?, ?, 1)
            ''', (username, password_hash, 'admin'))
            self._close_conn(conn)
            print(f"[OK] 默认管理员账户 {username} 已创建（首次登录将强制修改密码）")
            return True
        except sqlite3.IntegrityError:
            self._close_conn(conn)
            return False  # 账户已存在（原账户与密码不受影响）

    def log_operation(self, user_id: int, operation_type: str,
                     operation_module: str, operation_content: str,
                     operation_result: str, ip_address: str = None):
        """记录操作日志

        Args:
            user_id: 用户ID
            operation_type: 操作类型（create/update/delete/export等）
            operation_module: 操作模块
            operation_content: 操作内容
            operation_result: 操作结果
            ip_address: IP地址
        """
        conn = self._get_connection()
        cursor = conn.cursor()

        try:
            cursor.execute('''
                INSERT INTO operation_logs
                (user_id, operation_type, operation_module, operation_content,
                 operation_result, ip_address)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (user_id, operation_type, operation_module, operation_content,
                  operation_result, ip_address))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e
        
    def get_operation_logs(self, page: int = 1, page_size: int = 100,
                           user_id: int = None, operation_type: str = None,
                           operation_module: str = None,
                           start_date: str = None, end_date: str = None) -> tuple:
        """分页查询操作日志（供日志审计界面使用）

        Args:
            page: 页码（从 1 开始）
            page_size: 每页条数
            user_id: 按用户过滤（None 为全部）
            operation_type: 按操作类型过滤（None 为全部）
            operation_module: 按模块模糊匹配（None 为全部）
            start_date: 起始日期 'YYYY-MM-DD'（含当天，None 为不限）
            end_date: 结束日期 'YYYY-MM-DD'（含当天，None 为不限）

        Returns:
            tuple: (rows, total)，rows 为本页记录 dict 列表（联查 username），total 为符合条件总条数
        """
        conditions, params = [], []
        if user_id is not None:
            conditions.append("l.user_id = ?")
            params.append(user_id)
        if operation_type:
            conditions.append("l.operation_type = ?")
            params.append(operation_type)
        if operation_module:
            conditions.append("l.operation_module LIKE ?")
            params.append(f"%{operation_module}%")
        if start_date:
            conditions.append("date(l.created_at) >= date(?)")
            params.append(start_date)
        if end_date:
            conditions.append("date(l.created_at) <= date(?)")
            params.append(end_date)
        where = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        base = " FROM operation_logs l LEFT JOIN users u ON l.user_id = u.id"

        conn = self._get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) AS cnt" + base + where, params)
            total = cursor.fetchone()['cnt']
            offset = max(int(page) - 1, 0) * int(page_size)
            cursor.execute(
                "SELECT l.*, u.username" + base + where +
                " ORDER BY l.created_at DESC, l.id DESC LIMIT ? OFFSET ?",
                params + [int(page_size), offset]
            )
            rows = [dict(r) for r in cursor.fetchall()]
        finally:
            self._close_conn(conn)
        return rows, total

    def change_password(self, user_id: int, old_password: str, new_password: str) -> tuple:
        """修改用户密码（P2 用户管理闭环）

        校验：原密码正确、新密码满足复杂度要求、新旧密码不同；
        成功后同步清除 must_change_password 强制改密标记。

        Args:
            user_id: 用户ID
            old_password: 原密码
            new_password: 新密码

        Returns:
            tuple: (是否成功, 消息)
        """
        from utils import PasswordUtil

        conn = self._get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT password_hash FROM users WHERE id = ?", (user_id,)
            )
            row = cursor.fetchone()
            if not row:
                return False, "用户不存在"
            if not PasswordUtil.verify_password(old_password, row['password_hash']):
                return False, "原密码错误"
            if PasswordUtil.verify_password(new_password, row['password_hash']):
                return False, "新密码不能与原密码相同"
            valid, msg = PasswordUtil.validate_password(new_password)
            if not valid:
                return False, msg
            new_hash = PasswordUtil.hash_password(new_password)
            cursor.execute(
                "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
                (new_hash, user_id)
            )
            return True, "密码修改成功"
        finally:
            self._close_conn(conn)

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

    def backup_database(self, backup_path: str):
        """备份数据库

        Args:
            backup_path: 备份文件路径
        """
        import shutil

        shutil.copy2(self.db_path, backup_path)
        return True

    def cleanup_temp_files(self, days_old: int = 7):
        """清理临时文件

        Args:
            days_old: 清理多少天前的临时文件,默认7天
        """
        import os
        import time
        from datetime import datetime, timedelta

        # 清理证据材料文件夹中的孤立文件
        evidence_dir = os.path.join(os.path.dirname(self.db_path), "evidence")
        if os.path.exists(evidence_dir):
            cutoff_time = time.time() - (days_old * 86400)  # days_old * 24 * 60 * 60
            cleaned_count = 0

            for filename in os.listdir(evidence_dir):
                filepath = os.path.join(evidence_dir, filename)
                if os.path.isfile(filepath):
                    file_mtime = os.path.getmtime(filepath)
                    if file_mtime < cutoff_time:
                        # 检查文件是否在数据库中存在
                        with self._conn_ctx() as conn:
                            cursor = conn.cursor()
                            cursor.execute('''
                                SELECT COUNT(*) FROM evidence_materials
                                WHERE file_path = ?
                            ''', (filepath,))
                            count = cursor.fetchone()[0]
                        
                        # 如果文件不在数据库中或文件已过旧,删除它
                        if count == 0 or file_mtime < cutoff_time:
                            try:
                                os.remove(filepath)
                                cleaned_count += 1
                            except Exception as e:
                                print(f"删除临时文件失败 {filepath}: {e}")

            if cleaned_count > 0:
                print(f"已清理 {cleaned_count} 个临时文件")

        return True

    def restore_database(self, backup_path: str):
        """恢复数据库

        Args:
            backup_path: 备份文件路径
        """
        import shutil

        # 先备份当前数据库
        current_backup = f"{self.db_path}.backup.{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        shutil.copy2(self.db_path, current_backup)

        # 恢复备份
        shutil.copy2(backup_path, self.db_path)
        return True

    def import_interview_items(self, json_file_path: str):
        """从JSON文件导入访谈评估项

        Args:
            json_file_path: JSON文件路径

        Returns:
            导入的记录数
        """
        import json

        with open(json_file_path, 'r', encoding='utf-8') as f:
            items = json.load(f)

        conn = self._get_connection()
        cursor = conn.cursor()

        try:
            imported_count = 0
            for item in items:
                try:
                    cursor.execute('''
                        INSERT OR REPLACE INTO interview_items
                        (item_code, major_category, sub_category, content,
                         assessment_object, risk_description, solution)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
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
                except Exception as e:
                    print(f"导入项 {item.get('ID')} 失败: {e}")
                    continue

            self._close_conn(conn)
            return imported_count
        except Exception as e:
            self._close_conn(conn)
            raise e

    def save_interview_result(self, project_id: int, item_id: int, result: str,
                              risk_level: str = None, notes: str = None,
                              user_id: int = None) -> int:
        """保存访谈评估结果

        Args:
            project_id: 项目ID
            item_id: 访谈项ID
            result: 评估结果（符合/部分符合/不符合/不适用）
            risk_level: 风险等级
            notes: 备注
            user_id: 用户ID

        Returns:
            结果ID
        """
        conn = self._get_connection()
        cursor = conn.cursor()

        try:
            cursor.execute('''
                INSERT OR REPLACE INTO interview_results
                (project_id, item_id, result, risk_level, notes,
                 updated_by, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ''', (project_id, item_id, result, risk_level, notes, user_id))

            result_id = cursor.lastrowid
            self._close_conn(conn)
            return result_id
        except Exception as e:
            self._close_conn(conn)
            raise e

    def save_interview_results_batch(self, project_id: int, results: List[Dict[str, Any]],
                                     user_id: int = None) -> Dict[int, int]:
        """批量保存访谈评估结果（P3：单连接事务，替代逐条开闭连接的 N+1 模式）

        语义与逐条保存一致：已存在则更新，否则插入；任一条失败整批回滚。

        Args:
            project_id: 项目ID
            results: 评估结果列表，每项含 item_id/target_type/result/risk_level/notes
            user_id: 用户ID

        Returns:
            dict: {item_id: result_id}
        """
        mapping: Dict[int, int] = {}
        with self._conn_ctx() as conn:
            try:
                cursor = conn.cursor()
                for data in results:
                    item_id = data.get("item_id")
                    if item_id is None:
                        continue
                    cursor.execute(
                        "SELECT id FROM interview_results WHERE project_id = ? AND item_id = ?",
                        (project_id, item_id)
                    )
                    existing = cursor.fetchone()
                    if existing:
                        cursor.execute(
                            '''UPDATE interview_results
                               SET target_type = ?, result = ?, risk_level = ?, notes = ?,
                                   updated_by = ?, updated_at = CURRENT_TIMESTAMP
                               WHERE project_id = ? AND item_id = ?''',
                            (data.get("target_type"), data.get("result"), data.get("risk_level"),
                             data.get("notes"), user_id, project_id, item_id)
                        )
                        mapping[item_id] = existing['id']
                    else:
                        cursor.execute(
                            '''INSERT INTO interview_results
                               (project_id, item_id, target_type, result, risk_level, notes, created_by)
                               VALUES (?, ?, ?, ?, ?, ?, ?)''',
                            (project_id, item_id, data.get("target_type"), data.get("result"),
                             data.get("risk_level"), data.get("notes"), user_id)
                        )
                        mapping[item_id] = cursor.lastrowid
            except Exception:
                conn.rollback()
                raise
        return mapping

    def get_interview_results(self, project_id: int, major_category: str = None) -> List[Dict[str, Any]]:
        """获取项目的访谈评估结果

        Args:
            project_id: 项目ID
            major_category: 评估大项（可选）

        Returns:
            访谈结果列表
        """
        with self._conn_ctx() as conn:
            cursor = conn.cursor()

            query = '''
                SELECT r.*, i.item_code, i.major_category, i.sub_category,
                       i.content, i.assessment_object,
                       i.risk_description, i.solution
                FROM interview_results r
                JOIN interview_items i ON r.item_id = i.id
                WHERE r.project_id = ?
            '''
            params = [project_id]

            if major_category:
                query += ' AND i.major_category = ?'
                params.append(major_category)

            query += ' ORDER BY i.major_category, i.sub_category, i.item_code'

            cursor.execute(query, params)
            results = [dict(row) for row in cursor.fetchall()]

        return results

    def delete_project(self, project_id: int) -> bool:
        """删除项目

        Args:
            project_id: 项目ID

        Returns:
            bool: 删除是否成功
        """
        try:
            with self._conn_ctx() as conn:
                cursor = conn.cursor()
                
                cursor.execute("DELETE FROM projects WHERE id = ?", (project_id,))
                
                return cursor.rowcount > 0
        except Exception as e:
            print(f"删除项目失败: {e}")
            return False

    def save_evidence(self, project_id: int, result_id: int, file_name: str,
                      file_path: str, file_size: int, file_type: str,
                      user_id: int = None) -> int:
        """保存佐证材料

        Args:
            project_id: 项目ID
            result_id: 评估结果ID
            file_name: 文件名
            file_path: 文件路径
            file_size: 文件大小
            file_type: 文件类型
            user_id: 上传用户ID

        Returns:
            佐证材料ID
        """
        conn = self._get_connection()
        cursor = conn.cursor()

        try:
            cursor.execute('''
                INSERT INTO evidence_materials
                (project_id, result_id, file_name, file_path, file_size, file_type, uploaded_by)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (project_id, result_id, file_name, file_path, file_size, file_type, user_id))

            evidence_id = cursor.lastrowid
            self._close_conn(conn)
            return evidence_id
        except Exception as e:
            self._close_conn(conn)
            raise e

    def get_evidence_materials(self, result_id: int) -> List[Dict[str, Any]]:
        """获取评估结果的佐证材料

        Args:
            result_id: 评估结果ID

        Returns:
            佐证材料列表
        """
        with self._conn_ctx() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM evidence_materials
                WHERE result_id = ?
                ORDER BY upload_time DESC
            ''', (result_id,))
            materials = [dict(row) for row in cursor.fetchall()]

        return materials

    def get_interview_items(self, major_category: str = None, sub_category: str = None) -> List[Dict[str, Any]]:
        """获取访谈评估项列表

        Args:
            major_category: 评估大项筛选 (可选)
            sub_category: 评估分项筛选 (可选)

        Returns:
            访谈项列表
        """
        with self._conn_ctx() as conn:
            cursor = conn.cursor()

            query = "SELECT * FROM interview_items"
            params = []

            if major_category:
                query += " WHERE major_category = ?"
                params.append(major_category)
                if sub_category:
                    query += " AND sub_category = ?"
                    params.append(sub_category)

            query += " ORDER BY item_code"

            cursor.execute(query, params)
            items = [dict(row) for row in cursor.fetchall()]

        return items

    # ==================== 数据资产调研相关方法 ====================

    def save_data_asset_structured(self, project_id: int, data: Dict[str, Any]) -> int:
        """保存结构化数据清单

        Args:
            project_id: 项目 ID
            data: 数据字典，包含 app_system, database_name, table_name 等字段

        Returns:
            记录 ID
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                INSERT INTO data_asset_structured
                (project_id, app_system, database_name, table_name, field_name,
                 field_description, data_volume, data_owner, data_user, data_manager,
                 updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ''', (project_id, data.get('app_system'), data.get('database_name'),
                  data.get('table_name'), data.get('field_name'),
                  data.get('field_description'), data.get('data_volume'),
                  data.get('data_owner'), data.get('data_user'),
                  data.get('data_manager')))
            record_id = cursor.lastrowid
            self._close_conn(conn)
            return record_id
        except Exception as e:
            self._close_conn(conn)
            raise e

    def get_data_asset_structured(self, project_id: int) -> List[Dict[str, Any]]:
        """获取结构化数据清单

        Args:
            project_id: 项目 ID

        Returns:
            记录列表
        """
        with self._conn_ctx() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM data_asset_structured
                WHERE project_id = ?
                ORDER BY id
            ''', (project_id,))
            return [dict(row) for row in cursor.fetchall()]

    def update_data_asset_structured(self, record_id: int, data: Dict[str, Any]) -> None:
        """更新结构化数据清单

        Args:
            record_id: 记录 ID
            data: 数据字典
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                UPDATE data_asset_structured
                SET app_system = ?, database_name = ?, table_name = ?,
                    field_name = ?, field_description = ?, data_volume = ?,
                    data_owner = ?, data_user = ?, data_manager = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (data.get('app_system'), data.get('database_name'),
                  data.get('table_name'), data.get('field_name'),
                  data.get('field_description'), data.get('data_volume'),
                  data.get('data_owner'), data.get('data_user'),
                  data.get('data_manager'), record_id))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def delete_data_asset_structured(self, record_id: int) -> None:
        """删除结构化数据清单记录

        Args:
            record_id: 记录 ID
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('DELETE FROM data_asset_structured WHERE id = ?', (record_id,))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def save_data_asset_unstructured(self, project_id: int, data: Dict[str, Any]) -> int:
        """保存非结构化数据清单

        Args:
            project_id: 项目 ID
            data: 数据字典

        Returns:
            记录 ID
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                INSERT INTO data_asset_unstructured
                (project_id, file_path, file_name, file_description, file_format,
                 file_volume, file_owner, file_user, file_manager, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ''', (project_id, data.get('file_path'), data.get('file_name'),
                  data.get('file_description'), data.get('file_format'),
                  data.get('file_volume'), data.get('file_owner'),
                  data.get('file_user'), data.get('file_manager')))
            record_id = cursor.lastrowid
            self._close_conn(conn)
            return record_id
        except Exception as e:
            self._close_conn(conn)
            raise e

    def get_data_asset_unstructured(self, project_id: int) -> List[Dict[str, Any]]:
        """获取非结构化数据清单"""
        with self._conn_ctx() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM data_asset_unstructured
                WHERE project_id = ?
                ORDER BY id
            ''', (project_id,))
            return [dict(row) for row in cursor.fetchall()]

    def update_data_asset_unstructured(self, record_id: int, data: Dict[str, Any]) -> None:
        """更新非结构化数据清单"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                UPDATE data_asset_unstructured
                SET file_path = ?, file_name = ?, file_description = ?,
                    file_format = ?, file_volume = ?, file_owner = ?,
                    file_user = ?, file_manager = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (data.get('file_path'), data.get('file_name'),
                  data.get('file_description'), data.get('file_format'),
                  data.get('file_volume'), data.get('file_owner'),
                  data.get('file_user'), data.get('file_manager'), record_id))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def delete_data_asset_unstructured(self, record_id: int) -> None:
        """删除非结构化数据清单记录"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('DELETE FROM data_asset_unstructured WHERE id = ?', (record_id,))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def save_data_asset_business_mapping(self, project_id: int, data: Dict[str, Any]) -> int:
        """保存业务信息映射清单"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                INSERT INTO data_asset_business_mapping
                (project_id, business_category, business_line, business_activity,
                 business_info_name, structured_mapping, unstructured_mapping,
                 data_item_description, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ''', (project_id, data.get('business_category'), data.get('business_line'),
                  data.get('business_activity'), data.get('business_info_name'),
                  data.get('structured_mapping'), data.get('unstructured_mapping'),
                  data.get('data_item_description')))
            record_id = cursor.lastrowid
            self._close_conn(conn)
            return record_id
        except Exception as e:
            self._close_conn(conn)
            raise e

    def get_data_asset_business_mapping(self, project_id: int) -> List[Dict[str, Any]]:
        """获取业务信息映射清单"""
        with self._conn_ctx() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM data_asset_business_mapping
                WHERE project_id = ?
                ORDER BY id
            ''', (project_id,))
            return [dict(row) for row in cursor.fetchall()]

    def update_data_asset_business_mapping(self, record_id: int, data: Dict[str, Any]) -> None:
        """更新业务信息映射清单"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                UPDATE data_asset_business_mapping
                SET business_category = ?, business_line = ?, business_activity = ?,
                    business_info_name = ?, structured_mapping = ?,
                    unstructured_mapping = ?, data_item_description = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (data.get('business_category'), data.get('business_line'),
                  data.get('business_activity'), data.get('business_info_name'),
                  data.get('structured_mapping'), data.get('unstructured_mapping'),
                  data.get('data_item_description'), record_id))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def delete_data_asset_business_mapping(self, record_id: int) -> None:
        """删除业务信息映射清单记录"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('DELETE FROM data_asset_business_mapping WHERE id = ?', (record_id,))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def save_data_asset_assignment(self, project_id: int, data: Dict[str, Any]) -> int:
        """保存数据赋值清单"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                INSERT INTO data_asset_assignment
                (project_id, data_code, data_name, data_owner, location,
                 data_scale_count, data_scale_capacity, security_level,
                 importance_level, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ''', (project_id, data.get('data_code'), data.get('data_name'),
                  data.get('data_owner'), data.get('location'),
                  data.get('data_scale_count'), data.get('data_scale_capacity'),
                  data.get('security_level'), data.get('importance_level')))
            record_id = cursor.lastrowid
            self._close_conn(conn)
            return record_id
        except Exception as e:
            self._close_conn(conn)
            raise e

    def get_data_asset_assignment(self, project_id: int) -> List[Dict[str, Any]]:
        """获取数据赋值清单"""
        with self._conn_ctx() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM data_asset_assignment
                WHERE project_id = ?
                ORDER BY id
            ''', (project_id,))
            return [dict(row) for row in cursor.fetchall()]

    def update_data_asset_assignment(self, record_id: int, data: Dict[str, Any]) -> None:
        """更新数据赋值清单"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                UPDATE data_asset_assignment
                SET data_code = ?, data_name = ?, data_owner = ?, location = ?,
                    data_scale_count = ?, data_scale_capacity = ?,
                    security_level = ?, importance_level = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (data.get('data_code'), data.get('data_name'),
                  data.get('data_owner'), data.get('location'),
                  data.get('data_scale_count'), data.get('data_scale_capacity'),
                  data.get('security_level'), data.get('importance_level'), record_id))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def delete_data_asset_assignment(self, record_id: int) -> None:
        """删除数据赋值清单记录"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('DELETE FROM data_asset_assignment WHERE id = ?', (record_id,))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def save_data_asset_processing_scene(self, project_id: int, data: Dict[str, Any]) -> int:
        """保存数据处理活动场景清单"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                INSERT INTO data_asset_processing_scene
                (project_id, scene_code, business_line, business_activity, subject,
                 environment, data_processing_activity, business_flow_description,
                 business_info_name, dataset_description, involved_systems,
                 lifecycle_description, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ''', (project_id, data.get('scene_code'), data.get('business_line'),
                  data.get('business_activity'), data.get('subject'),
                  data.get('environment'), data.get('data_processing_activity'),
                  data.get('business_flow_description'), data.get('business_info_name'),
                  data.get('dataset_description'), data.get('involved_systems'),
                  data.get('lifecycle_description')))
            record_id = cursor.lastrowid
            self._close_conn(conn)
            return record_id
        except Exception as e:
            self._close_conn(conn)
            raise e

    def get_data_asset_processing_scene(self, project_id: int) -> List[Dict[str, Any]]:
        """获取数据处理活动场景清单"""
        with self._conn_ctx() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM data_asset_processing_scene
                WHERE project_id = ?
                ORDER BY id
            ''', (project_id,))
            return [dict(row) for row in cursor.fetchall()]

    def update_data_asset_processing_scene(self, record_id: int, data: Dict[str, Any]) -> None:
        """更新数据处理活动场景清单"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                UPDATE data_asset_processing_scene
                SET scene_code = ?, business_line = ?, business_activity = ?,
                    subject = ?, environment = ?, data_processing_activity = ?,
                    business_flow_description = ?, business_info_name = ?,
                    dataset_description = ?, involved_systems = ?,
                    lifecycle_description = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (data.get('scene_code'), data.get('business_line'),
                  data.get('business_activity'), data.get('subject'),
                  data.get('environment'), data.get('data_processing_activity'),
                  data.get('business_flow_description'), data.get('business_info_name'),
                  data.get('dataset_description'), data.get('involved_systems'),
                  data.get('lifecycle_description'), record_id))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def delete_data_asset_processing_scene(self, record_id: int) -> None:
        """删除数据处理活动场景清单记录"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('DELETE FROM data_asset_processing_scene WHERE id = ?', (record_id,))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def save_data_asset_flow(self, project_id: int, data: Dict[str, Any]) -> int:
        """保存应用系统数据流向清单"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                INSERT INTO data_asset_flow
                (project_id, scene_code, business_info_name, dataset_description,
                 data_source, data_destination, data_structure, exchange_protocol,
                 exchange_interface, exchange_type, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ''', (project_id, data.get('scene_code'), data.get('business_info_name'),
                  data.get('dataset_description'), data.get('data_source'),
                  data.get('data_destination'), data.get('data_structure'),
                  data.get('exchange_protocol'), data.get('exchange_interface'),
                  data.get('exchange_type')))
            record_id = cursor.lastrowid
            self._close_conn(conn)
            return record_id
        except Exception as e:
            self._close_conn(conn)
            raise e

    def get_data_asset_flow(self, project_id: int) -> List[Dict[str, Any]]:
        """获取应用系统数据流向清单"""
        with self._conn_ctx() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM data_asset_flow
                WHERE project_id = ?
                ORDER BY id
            ''', (project_id,))
            return [dict(row) for row in cursor.fetchall()]

    def update_data_asset_flow(self, record_id: int, data: Dict[str, Any]) -> None:
        """更新应用系统数据流向清单"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                UPDATE data_asset_flow
                SET scene_code = ?, business_info_name = ?, dataset_description = ?,
                    data_source = ?, data_destination = ?, data_structure = ?,
                    exchange_protocol = ?, exchange_interface = ?,
                    exchange_type = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (data.get('scene_code'), data.get('business_info_name'),
                  data.get('dataset_description'), data.get('data_source'),
                  data.get('data_destination'), data.get('data_structure'),
                  data.get('exchange_protocol'), data.get('exchange_interface'),
                  data.get('exchange_type'), record_id))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def delete_data_asset_flow(self, record_id: int) -> None:
        """删除应用系统数据流向清单记录"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('DELETE FROM data_asset_flow WHERE id = ?', (record_id,))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def save_data_asset_security_measure(self, project_id: int, data: Dict[str, Any]) -> int:
        """保存已有安全措施清单"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                INSERT INTO data_asset_security_measures
                (project_id, measure_code, measure_name, measure_description,
                 related_scene, measure_type, measure_effectiveness, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ''', (project_id, data.get('measure_code'), data.get('measure_name'),
                  data.get('measure_description'), data.get('related_scene'),
                  data.get('measure_type'), data.get('measure_effectiveness')))
            record_id = cursor.lastrowid
            self._close_conn(conn)
            return record_id
        except Exception as e:
            self._close_conn(conn)
            raise e

    def get_data_asset_security_measures(self, project_id: int) -> List[Dict[str, Any]]:
        """获取已有安全措施清单"""
        with self._conn_ctx() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM data_asset_security_measures
                WHERE project_id = ?
                ORDER BY id
            ''', (project_id,))
            return [dict(row) for row in cursor.fetchall()]

    def update_data_asset_security_measure(self, record_id: int, data: Dict[str, Any]) -> None:
        """更新已有安全措施清单"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                UPDATE data_asset_security_measures
                SET measure_code = ?, measure_name = ?, measure_description = ?,
                    related_scene = ?, measure_type = ?,
                    measure_effectiveness = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (data.get('measure_code'), data.get('measure_name'),
                  data.get('measure_description'), data.get('related_scene'),
                  data.get('measure_type'), data.get('measure_effectiveness'), record_id))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e

    def delete_data_asset_security_measure(self, record_id: int) -> None:
        """删除已有安全措施清单记录"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('DELETE FROM data_asset_security_measures WHERE id = ?', (record_id,))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e


if __name__ == "__main__":
    # 测试数据库初始化
    db = DatabaseManager()
    db.create_default_admin()
    print("数据库初始化成功！")
