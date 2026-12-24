# -*- coding: utf-8 -*-
"""数据库核查仓储（N1 存储侧敏感检测 / N2 弱口令 / B 配置现查 / N9 快照）。"""
import json
import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger("dsra.repo.dbprobe")


class DbProbeRepoMixin:
    """db_credentials / db_probe_runs / assessment_snapshots 数据访问。"""

    # ------------------------------------------------------------
    # 凭据
    # ------------------------------------------------------------
    def list_db_credentials(self, project_id: int) -> List[Dict[str, Any]]:
        with self._conn_ctx() as conn:
            rows = conn.execute(
                "SELECT * FROM db_credentials WHERE project_id = ? ORDER BY id",
                (project_id,)).fetchall()
        return [dict(r) for r in rows]

    def add_db_credential(self, project_id: int, label: str, kind: str,
                          host: str, port: Optional[int], username: str = "",
                          password_enc: str = "", db_name: str = "",
                          use_tls: bool = False, note: str = "",
                          created_by: int = None) -> int:
        with self._conn_ctx() as conn:
            cur = conn.execute(
                "INSERT INTO db_credentials (project_id, label, kind, host, port, "
                "username, password_enc, db_name, use_tls, note, created_by) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (project_id, label, kind, host, port or 0, username,
                 password_enc, db_name, 1 if use_tls else 0, note, created_by))
            return cur.lastrowid

    def delete_db_credential(self, credential_id: int, project_id: int):
        with self._conn_ctx() as conn:
            conn.execute(
                "DELETE FROM db_credentials WHERE id = ? AND project_id = ?",
                (credential_id, project_id))

    # ------------------------------------------------------------
    # 核查运行记录
    # ------------------------------------------------------------
    def save_db_probe_run(self, project_id: int, credential_id: Optional[int],
                          kind: str, host: str, port: int,
                          authorization_ref: str = "",
                          created_by: int = None) -> int:
        with self._conn_ctx() as conn:
            cur = conn.execute(
                "INSERT INTO db_probe_runs (project_id, credential_id, kind, host, "
                "port, authorization_ref, created_by) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (project_id, credential_id, kind, host, port,
                 authorization_ref, created_by))
            return cur.lastrowid

    def finish_db_probe_run(self, run_id: int, status: str,
                            findings_count: int = 0, tables_scanned: int = 0,
                            fields_scanned: int = 0, error: str = ""):
        with self._conn_ctx() as conn:
            conn.execute(
                "UPDATE db_probe_runs SET status = ?, findings_count = ?, "
                "tables_scanned = ?, fields_scanned = ?, error = ? WHERE id = ?",
                (status, findings_count, tables_scanned, fields_scanned,
                 error[:500], run_id))

    def list_db_probe_runs(self, project_id: int, limit: int = 20
                           ) -> List[Dict[str, Any]]:
        with self._conn_ctx() as conn:
            rows = conn.execute(
                "SELECT * FROM db_probe_runs WHERE project_id = ? "
                "ORDER BY id DESC LIMIT ?", (project_id, limit)).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------
    # N9 基线快照
    # ------------------------------------------------------------
    def create_assessment_snapshot(self, project_id: int, label: str,
                                   payload: Dict[str, Any],
                                   created_by: int = None) -> int:
        import hashlib
        text = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                          default=str)
        checksum = hashlib.sha256(text.encode("utf-8")).hexdigest()
        with self._conn_ctx() as conn:
            cur = conn.execute(
                "INSERT INTO assessment_snapshots (project_id, label, payload, "
                "checksum, created_by) VALUES (?, ?, ?, ?, ?)",
                (project_id, label, text, checksum, created_by))
            return cur.lastrowid

    def list_assessment_snapshots(self, project_id: int, limit: int = 30
                                  ) -> List[Dict[str, Any]]:
        with self._conn_ctx() as conn:
            rows = conn.execute(
                "SELECT id, project_id, label, checksum, created_at "
                "FROM assessment_snapshots WHERE project_id = ? "
                "ORDER BY id DESC LIMIT ?", (project_id, limit)).fetchall()
        return [dict(r) for r in rows]

    def get_assessment_snapshot(self, snapshot_id: int) -> Optional[Dict[str, Any]]:
        with self._conn_ctx() as conn:
            row = conn.execute(
                "SELECT * FROM assessment_snapshots WHERE id = ?",
                (snapshot_id,)).fetchone()
        if not row:
            return None
        data = dict(row)
        try:
            data["payload_obj"] = json.loads(data["payload"])
        except (ValueError, TypeError):
            data["payload_obj"] = {}
        return data

    @staticmethod
    def diff_snapshots(old_payload: Dict[str, Any], new_payload: Dict[str, Any]
                       ) -> List[Dict[str, Any]]:
        """比较两个快照 payload（扁平静态结构），返回差异条目列表。"""
        diffs: List[Dict[str, Any]] = []
        keys = sorted(set(old_payload) | set(new_payload))
        for k in keys:
            a, b = old_payload.get(k), new_payload.get(k)
            if a == b:
                continue
            if isinstance(a, (int, float)) and isinstance(b, (int, float)):
                diffs.append({"key": k, "old": a, "new": b, "delta": b - a})
            elif isinstance(a, list) and isinstance(b, list):
                diffs.append({"key": k, "old": f"{len(a)} 项",
                              "new": f"{len(b)} 项", "delta": len(b) - len(a)})
            else:
                diffs.append({"key": k, "old": a, "new": b})
        return diffs
