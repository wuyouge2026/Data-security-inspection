# -*- coding: utf-8 -*-
"""技术核查结果仓储（层次 A）

O6 拆分：方法体自 database.py 原样迁入（Mixin 组合，行为不变）。
依赖的连接管理/锁/迁移由 repositories.base.DatabaseCore 提供（运行时经 MRO 解析）。
"""
import json
import logging
from typing import Any, Dict, List


logger = logging.getLogger("dsra.database")


class TechcheckRepoMixin:


    def save_tech_check_result(self, project_id: int, check_type: str,
                               source_type: str, file_name: str, file_hash: str,
                               rule_set_names: str, rule_set_version: str,
                               summary: str, item_verdicts: str, findings: str,
                               file_error: str = "", user_id: int = None) -> int:
        """保存一条技术核查结果（自动判定草稿）

        Args:
            project_id: 项目ID
            check_type: 核查类型（config_baseline / account_privilege / unknown）
            source_type: 来源（manual_import=技术核查页导入 / evidence_upload=佐证材料上传触发）
            file_name: 取证文件名
            file_hash: 文件 SHA-256
            rule_set_names: 命中规则集名（JSON 数组文本）
            rule_set_version: 规则库版本
            summary: 判定汇总（JSON 文本）
            item_verdicts: 题项级判定（JSON 文本）
            findings: 规则级明细（JSON 文本）
            file_error: 文件级异常信息（为空表示正常解析）
            user_id: 操作用户ID

        Returns:
            新记录ID
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                INSERT INTO tech_check_results
                (project_id, check_type, source_type, file_name, file_hash,
                 rule_set_names, rule_set_version, summary, item_verdicts,
                 findings, file_error, review_status, created_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_review', ?)
            ''', (project_id, check_type, source_type, file_name, file_hash,
                  rule_set_names, rule_set_version, summary, item_verdicts,
                  findings, file_error, user_id))
            new_id = cursor.lastrowid
            self._close_conn(conn)
            return new_id
        except Exception as e:
            self._close_conn(conn)
            raise e


    def get_tech_check_results(self, project_id: int) -> List[Dict[str, Any]]:
        """获取项目全部技术核查结果（主线程）"""
        with self._conn_ctx() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM tech_check_results
                WHERE project_id = ?
                ORDER BY created_at DESC, id DESC
            ''', (project_id,))
            return [dict(row) for row in cursor.fetchall()]


    def get_tech_check_results_unlocked(self, project_id: int) -> List[Dict[str, Any]]:
        """获取项目全部技术核查结果（后台线程用，不带锁）"""
        conn = self._get_connection_unlocked()
        try:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM tech_check_results
                WHERE project_id = ?
                ORDER BY created_at DESC, id DESC
            ''', (project_id,))
            return [dict(row) for row in cursor.fetchall()]
        finally:
            conn.close()


    def get_tech_check_item_hints(self, project_id: int) -> Dict[str, Dict[str, Any]]:
        """获取题项级技术核查提示（仅取已确认复核的记录）

        Returns:
            {item_code: {verdict_label, file_name, detail, rule_ids}}
        """
        hints: Dict[str, Dict[str, Any]] = {}
        for row in self.get_tech_check_results(project_id):
            if row.get("review_status") != "confirmed":
                continue
            try:
                verdicts = json.loads(row.get("item_verdicts") or "{}")
            except (ValueError, TypeError):
                continue
            for item_code, info in verdicts.items():
                existing = hints.get(item_code)
                if existing is None:
                    hints[item_code] = {
                        "verdict_label": info.get("verdict_label", ""),
                        "file_name": row.get("file_name", ""),
                        "detail": info.get("detail", ""),
                        "rule_ids": info.get("rule_ids", []),
                    }
                else:
                    existing["detail"] = existing.get("detail", "")
        return hints


    def update_tech_check_review(self, result_id: int, review_status: str,
                                 user_id: int = None) -> None:
        """人工复核技术核查结果（pending_review → confirmed / rejected）"""
        if review_status not in ("confirmed", "rejected", "pending_review"):
            raise ValueError(f"非法的复核状态: {review_status}")
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                UPDATE tech_check_results
                SET review_status = ?, reviewed_by = ?,
                    reviewed_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (review_status, user_id, result_id))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e


    def delete_tech_check_result(self, result_id: int, project_id: int = None) -> bool:
        """删除技术核查结果"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            if project_id is not None:
                cursor.execute(
                    "DELETE FROM tech_check_results WHERE id = ? AND project_id = ?",
                    (result_id, project_id))
            else:
                cursor.execute("DELETE FROM tech_check_results WHERE id = ?", (result_id,))
            deleted = cursor.rowcount > 0
            self._close_conn(conn)
            return deleted
        except Exception as e:
            self._close_conn(conn)
            raise e


    def update_evidence_auto_check(self, evidence_id: int, auto_check: str) -> None:
        """写回佐证材料的自动核查摘要（JSON 文本；传入 None 清除）"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute(
                "UPDATE evidence_materials SET auto_check = ? WHERE id = ?",
                (auto_check, evidence_id))
            self._close_conn(conn)
        except Exception as e:
            self._close_conn(conn)
            raise e
