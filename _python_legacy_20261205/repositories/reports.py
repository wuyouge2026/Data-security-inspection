# -*- coding: utf-8 -*-
"""报告历史仓储（A5）

O6 拆分：方法体自 database.py 原样迁入（Mixin 组合，行为不变）。
依赖的连接管理/锁/迁移由 repositories.base.DatabaseCore 提供（运行时经 MRO 解析）。
"""
import logging
from typing import Any, Dict, List


logger = logging.getLogger("dsra.database")


class ReportsRepoMixin:


    def add_report_history(self, project_id: int, report_version: str,
                           report_path: str, user_id: int = None) -> int:
        """记录一次报告生成/导出（A5：Py 版此前从未写入该表）"""
        with self._conn_ctx() as conn:
            cursor = conn.execute(
                "INSERT INTO report_history (project_id, report_version, report_path, generated_by) "
                "VALUES (?, ?, ?, ?)",
                (project_id, report_version, report_path, user_id),
            )
            return cursor.lastrowid


    def get_report_history(self, project_id: int) -> List[Dict[str, Any]]:
        with self._conn_ctx() as conn:
            rows = conn.execute(
                "SELECT h.*, u.username AS generated_by_name "
                "FROM report_history h LEFT JOIN users u ON h.generated_by = u.id "
                "WHERE h.project_id = ? ORDER BY h.generated_at DESC, h.id DESC",
                (project_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # 工具箱证据导入与复核（缺失补齐 A2）+ 层次B/Web探测 findings 共用工作流（A1/A3）
    # ------------------------------------------------------------------
