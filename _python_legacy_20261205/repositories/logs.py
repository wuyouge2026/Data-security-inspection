# -*- coding: utf-8 -*-
"""操作日志仓储（写入/分页查询/保留清理；O15 哈希链）

O6 拆分：方法体自 database.py 原样迁入（Mixin 组合，行为不变）。
依赖的连接管理/锁/迁移由 repositories.base.DatabaseCore 提供（运行时经 MRO 解析）。
"""
import hashlib
import json
import logging
from datetime import datetime
from typing import Any, Dict, List

from config import LOG_RETENTION_DAYS

logger = logging.getLogger("dsra.database")


class LogsRepoMixin:


    def log_operation(self, user_id: int, operation_type: str,
                     operation_module: str, operation_content: str,
                     operation_result: str, ip_address: str = None) -> int:
        """记录操作日志（整改 O15：哈希链防篡改）

        每条日志记录 prev_hash（上一条 self_hash）与
        self_hash = sha256(prev_hash + 规范化载荷)；审计页可全链重算校验。

        Returns:
            int: 日志条目 ID
        """
        with self._conn_ctx() as conn:
            last = conn.execute(
                "SELECT self_hash FROM operation_logs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = (last["self_hash"] if last and last["self_hash"] else "") or ""
            created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            payload = json.dumps({
                "user_id": user_id,
                "operation_type": operation_type,
                "operation_module": operation_module,
                "operation_content": operation_content,
                "operation_result": operation_result,
                "ip_address": ip_address,
                "created_at": created_at,
            }, ensure_ascii=False, sort_keys=True)
            self_hash = hashlib.sha256(
                (prev_hash + payload).encode("utf-8")).hexdigest()
            cursor = conn.execute(
                "INSERT INTO operation_logs "
                "(user_id, operation_type, operation_module, operation_content, "
                "operation_result, ip_address, created_at, prev_hash, self_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (user_id, operation_type, operation_module, operation_content,
                 operation_result, ip_address, created_at, prev_hash, self_hash))
            return cursor.lastrowid

    def verify_operation_log_chain(self) -> Dict[str, Any]:
        """O15：操作日志哈希链全链完整性校验

        历史无哈希（self_hash 为空）的记录跳过校验；
        链校验自第一条带哈希的记录起逐条重算。

        Returns:
            dict: {checked, broken: [被篡改的记录ID], ok}
        """
        with self._conn_ctx() as conn:
            rows = conn.execute(
                "SELECT * FROM operation_logs ORDER BY id").fetchall()
        # 前置记录存在性：self_hash 在库中即可回溯（缺失 = 合法清理边界）
        existing_self = {r["self_hash"] for r in rows if r["self_hash"]}
        broken: List[int] = []
        checked = 0
        for r in rows:
            if not r["self_hash"]:
                continue  # 历史记录无哈希，跳过
            prev = r["prev_hash"] or ""
            payload = json.dumps({
                "user_id": r["user_id"],
                "operation_type": r["operation_type"],
                "operation_module": r["operation_module"],
                "operation_content": r["operation_content"],
                "operation_result": r["operation_result"],
                "ip_address": r["ip_address"],
                "created_at": (r["created_at"] or "")[:19],
            }, ensure_ascii=False, sort_keys=True)
            if prev == "":
                # 链头：空前缀重算
                expected = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            elif prev in existing_self:
                expected = hashlib.sha256(
                    (prev + payload).encode("utf-8")).hexdigest()
            else:
                # 前置记录已被合法清理：无法重算，跳过校验（链自本行起锚定）
                continue
            if r["self_hash"] != expected:
                broken.append(r["id"])
            checked += 1
        return {"checked": checked, "broken": broken,
                "ok": not broken and checked > 0}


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
            # 整改 R15：转义 LIKE 通配符，用户输入 %/_ 按字面匹配
            escaped = (operation_module.replace("\\", "\\\\")
                                .replace("%", "\\%")
                                .replace("_", "\\_"))
            conditions.append("l.operation_module LIKE ? ESCAPE '\\'")
            params.append(f"%{escaped}%")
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


    def cleanup_operation_logs(self, days_old: int = None) -> int:
        """按保留天数清理操作日志（整改 R8：兑现系统配置页承诺）

        O15 语义：删除旧记录会在剩余链中产生合法边界，
        verify_operation_log_chain 对前置缺失的记录跳过校验。

        Args:
            days_old: 保留天数；None 时读取 system_config 的 log_retention_days，
                      未配置时回退 config.LOG_RETENTION_DAYS（365）

        Returns:
            int: 删除的日志条数
        """
        if days_old is None:
            days_old = self._get_log_retention_days()
        days_old = max(int(days_old), 1)
        deleted = 0
        with self._conn_ctx() as conn:
            cursor = conn.execute(
                "DELETE FROM operation_logs WHERE date(created_at) < date('now', ?)",
                (f"-{days_old} days",),
            )
            deleted = cursor.rowcount
        if deleted:
            # operation_logs.user_id 为 NOT NULL，启动期无用户上下文，
            # 清理动作记录到应用日志（logs/dsra.log）而非操作日志表
            logger.info("已清理超过 %d 天的操作日志：删除 %d 条", days_old, deleted)
        return deleted


    def _get_log_retention_days(self) -> int:
        """读取日志保留天数配置（未配置回退默认值）"""
        try:
            with self._conn_ctx() as conn:
                row = conn.execute(
                    "SELECT config_value FROM system_config "
                    "WHERE config_key = 'log_retention_days'"
                ).fetchone()
            return int(row["config_value"]) if row else LOG_RETENTION_DAYS
        except Exception:
            return LOG_RETENTION_DAYS
