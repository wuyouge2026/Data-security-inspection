# -*- coding: utf-8 -*-
"""技术核查工具运行审计仓储（tool_runs，P0-4）。"""
import json
import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger("dsra.repo.toolruns")


class ToolRunsRepoMixin:

    def save_tool_run(self, result: Dict[str, Any]) -> int:
        """写入一次工具运行记录（由 tool_runtime.save_tool_run 调用）。"""
        project_id = result.get("project_id")
        session = "project" if project_id else "temp"
        severity = result.get("summary", {})
        with self._conn_ctx() as conn:
            cur = conn.execute(
                "INSERT INTO tool_runs (project_id, tool, title, session, targets, "
                "params, authorization, operator, findings_count, severity_counts, "
                "duration_ms, status, result_path) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (project_id, result.get("tool", ""), result.get("title", ""),
                 session,
                 json.dumps(result.get("targets", []), ensure_ascii=False),
                 json.dumps(result.get("params", {}), ensure_ascii=False, default=str),
                 result.get("authorization", ""), result.get("operator", ""),
                 result.get("summary", {}).get("total", 0),
                 json.dumps(severity, ensure_ascii=False),
                 result.get("duration_ms", 0),
                 result.get("status", "success"),
                 (result.get("artifacts") or [""])[0]))
            return cur.lastrowid

    def list_tool_runs(self, project_id: Optional[int] = None,
                       limit: int = 50) -> List[Dict[str, Any]]:
        with self._conn_ctx() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM tool_runs WHERE project_id = ? OR project_id IS NULL "
                    "ORDER BY id DESC LIMIT ?", (project_id, limit)).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM tool_runs ORDER BY id DESC LIMIT ?",
                    (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            for key in ("targets", "params", "severity_counts"):
                try:
                    d[key] = json.loads(d.get(key) or "null")
                except (ValueError, TypeError):
                    pass
            out.append(d)
        return out

    def count_tool_runs(self) -> int:
        with self._conn_ctx() as conn:
            return conn.execute("SELECT COUNT(*) FROM tool_runs").fetchone()[0]
