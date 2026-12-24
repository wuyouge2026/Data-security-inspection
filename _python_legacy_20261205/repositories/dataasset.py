# -*- coding: utf-8 -*-
"""数据资产台账仓储（三层面/数据流图）

O6 拆分：方法体自 database.py 原样迁入（Mixin 组合，行为不变）。
依赖的连接管理/锁/迁移由 repositories.base.DatabaseCore 提供（运行时经 MRO 解析）。
"""
import logging
from typing import Any, Dict, List, Optional


logger = logging.getLogger("dsra.database")


class DataassetRepoMixin:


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
                 related_scene, measure_type, measure_effectiveness,
                 evaluation_status, rectification_status, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ''', (project_id, data.get('measure_code'), data.get('measure_name'),
                  data.get('measure_description'), data.get('related_scene'),
                  data.get('measure_type'), data.get('measure_effectiveness'),
                  data.get('evaluation_status'), data.get('rectification_status')))
            record_id = cursor.lastrowid
            self._close_conn(conn)
            return record_id
        except Exception as e:
            self._close_conn(conn)
            raise e


    def get_data_flow_diagram(self, project_id: int) -> Optional[Dict[str, Any]]:
        """获取项目手工绘制的数据流图布局（无则返回 None）"""
        with self._conn_ctx() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT id, project_id, title, nodes_json, edges_json, updated_at
                FROM data_flow_diagrams WHERE project_id = ?
            ''', (project_id,))
            row = cursor.fetchone()
            if not row:
                return None
            import json as _json
            try:
                nodes = _json.loads(row['nodes_json'])
                edges = _json.loads(row['edges_json'])
            except Exception:
                return None
            return {
                'id': row['id'],
                'project_id': row['project_id'],
                'title': row['title'],
                'nodes': nodes,
                'edges': edges,
                'updated_at': row['updated_at'],
            }


    def save_data_flow_diagram(self, project_id: int, nodes: List[dict],
                               edges: List[dict], title: str = '数据流图') -> int:
        """保存项目数据流图布局（UPSERT，项目唯一）"""
        import json as _json
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                INSERT INTO data_flow_diagrams (project_id, title, nodes_json, edges_json, updated_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(project_id) DO UPDATE SET
                    title = excluded.title,
                    nodes_json = excluded.nodes_json,
                    edges_json = excluded.edges_json,
                    updated_at = CURRENT_TIMESTAMP
            ''', (project_id, title, _json.dumps(nodes, ensure_ascii=False),
                  _json.dumps(edges, ensure_ascii=False)))
            record_id = cursor.lastrowid
            conn.commit()
            self._close_conn(conn)
            return record_id
        except Exception as e:
            self._close_conn(conn)
            raise e


    def delete_data_flow_diagram(self, project_id: int) -> None:
        """删除项目数据流图布局（恢复为自动布局）"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('DELETE FROM data_flow_diagrams WHERE project_id = ?', (project_id,))
            conn.commit()
            self._close_conn(conn)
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
                    measure_effectiveness = ?, evaluation_status = ?,
                    rectification_status = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (data.get('measure_code'), data.get('measure_name'),
                  data.get('measure_description'), data.get('related_scene'),
                  data.get('measure_type'), data.get('measure_effectiveness'),
                  data.get('evaluation_status'), data.get('rectification_status'), record_id))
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
