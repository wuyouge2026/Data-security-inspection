# -*- coding: utf-8 -*-
"""调研访谈仓储（题库/结果/批量保存）

O6 拆分：方法体自 database.py 原样迁入（Mixin 组合，行为不变）。
依赖的连接管理/锁/迁移由 repositories.base.DatabaseCore 提供（运行时经 MRO 解析）。
"""
import json
import logging
from typing import Any, Dict, List


logger = logging.getLogger("dsra.database")


class InterviewRepoMixin:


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


    def import_interview_items(self, json_file_path: str):
        """从JSON文件导入访谈评估项

        Args:
            json_file_path: JSON文件路径

        Returns:
            导入的记录数
        """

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
                    logger.warning("导入项 %s 失败: %s", item.get('ID'), e)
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
