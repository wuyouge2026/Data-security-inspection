# -*- coding: utf-8 -*-
"""层次 B 主动核查仓储（白名单/任务/资产暴露面）

O6 拆分：方法体自 database.py 原样迁入（Mixin 组合，行为不变）。
依赖的连接管理/锁/迁移由 repositories.base.DatabaseCore 提供（运行时经 MRO 解析）。
"""
import logging
from typing import Any, Dict, List, Optional


logger = logging.getLogger("dsra.database")


class LayerbRepoMixin:


    def list_layerb_whitelist(self, project_id: int) -> List[Dict[str, Any]]:
        with self._conn_ctx() as conn:
            rows = conn.execute(
                "SELECT * FROM layerb_whitelist WHERE project_id = ? ORDER BY id",
                (project_id,),
            ).fetchall()
        return [dict(r) for r in rows]


    def add_layerb_whitelist(self, project_id: int, rule_type: str,
                             pattern: str, note: str = "",
                             effective_from: str = None,
                             effective_to: str = None,
                             enabled: bool = True) -> int:
        if rule_type not in ("ip", "cidr", "port", "url", "regex"):
            raise ValueError("规则类型仅支持 ip/cidr/port/url/regex")
        if rule_type == "regex":
            import re as _re
            try:
                _re.compile(pattern)
            except _re.error as e:
                raise ValueError(f"正则表达式非法：{e}")
        with self._conn_ctx() as conn:
            cursor = conn.execute(
                "INSERT INTO layerb_whitelist (project_id, rule_type, pattern, "
                "note, effective_from, effective_to, enabled) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (project_id, rule_type, pattern, note,
                 (effective_from or "").strip() or None,
                 (effective_to or "").strip() or None,
                 1 if enabled else 0))
            return cursor.lastrowid

    def export_layerb_whitelist(self, project_id: int) -> List[Dict[str, Any]]:
        """导出白名单（JSON 友好结构，不含 id/命中计数）。"""
        rules = self.list_layerb_whitelist(project_id)
        return [{
            "rule_type": r.get("rule_type"),
            "pattern": r.get("pattern"),
            "note": r.get("note") or "",
            "effective_from": r.get("effective_from") or "",
            "effective_to": r.get("effective_to") or "",
            "enabled": bool(r.get("enabled", 1)),
        } for r in rules]

    def import_layerb_whitelist(self, project_id: int, items: List[Dict[str, Any]]
                                ) -> Dict[str, int]:
        """导入白名单（逐条校验，返回 {imported, skipped}）。"""
        imported = skipped = 0
        for item in items or []:
            try:
                self.add_layerb_whitelist(
                    project_id, str(item.get("rule_type", "")).strip(),
                    str(item.get("pattern", "")).strip(),
                    str(item.get("note", "") or ""),
                    item.get("effective_from") or None,
                    item.get("effective_to") or None,
                    bool(item.get("enabled", True)))
                imported += 1
            except (ValueError, TypeError):
                skipped += 1
        return {"imported": imported, "skipped": skipped}


    def delete_layerb_whitelist(self, rule_id: int, project_id: int):
        with self._conn_ctx() as conn:
            conn.execute(
                "DELETE FROM layerb_whitelist WHERE id = ? AND project_id = ?",
                (rule_id, project_id))


    def bump_layerb_whitelist_hits(self, rule_ids):
        """白名单命中计数（批量一次提交，供扫描线程收尾时调用）"""
        if not rule_ids:
            return
        with self._conn_ctx() as conn:
            conn.executemany(
                "UPDATE layerb_whitelist SET hit_count = hit_count + 1 WHERE id = ?",
                [(rid,) for rid in rule_ids])


    def save_layerb_task(self, project_id: int, targets: str, ports: str,
                         scope: str, authorization_ref: str,
                         user_id: int = None) -> int:
        with self._conn_ctx() as conn:
            cursor = conn.execute(
                "INSERT INTO layerb_scan_tasks (project_id, targets, ports, scope, "
                "authorization_ref, created_by) VALUES (?, ?, ?, ?, ?, ?)",
                (project_id, targets, ports, scope, authorization_ref, user_id))
            return cursor.lastrowid


    def finish_layerb_task(self, task_id: int, status: str, hosts_found: int,
                           findings_count: int, suppressed_count: int,
                           duration_ms: int):
        with self._conn_ctx() as conn:
            conn.execute(
                "UPDATE layerb_scan_tasks SET status=?, hosts_found=?, findings_count=?, "
                "suppressed_count=?, duration_ms=? WHERE id=?",
                (status, hosts_found, findings_count, suppressed_count, duration_ms, task_id))


    def get_last_layerb_task(self, project_id: int) -> Optional[Dict[str, Any]]:
        with self._conn_ctx() as conn:
            row = conn.execute(
                "SELECT * FROM layerb_scan_tasks WHERE project_id = ? "
                "ORDER BY id DESC LIMIT 1", (project_id,)).fetchone()
        return dict(row) if row else None

    # ------------------------------------------------------------------
    # NVD 漏洞库（缺失补齐 A3）
    # ------------------------------------------------------------------


    def get_asset_cve_exposure(self, project_id: int) -> List[Dict[str, Any]]:
        """D19：资产暴露面反查——台账 IP + 层次B 发现端口 → 服务 → CVE 关联

        Returns:
            [{ip, ports, services, cve_count, cves}]
        """
        import re as _re
        with self._conn_ctx() as conn:
            asset_rows = conn.execute(
                "SELECT DISTINCT app_system FROM data_asset_structured "
                "WHERE project_id = ? AND app_system != ''",
                (project_id,)).fetchall()
            finding_rows = conn.execute(
                "SELECT target_text FROM evidence_findings "
                "WHERE project_id = ? AND source_type = 'layerb_scan'",
                (project_id,)).fetchall()
        ip_ports: Dict[str, set] = {}
        for r in finding_rows:
            m = _re.match(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+)", r["target_text"] or "")
            if m:
                ip_ports.setdefault(m.group(1), set()).add(int(m.group(2)))
        ips = sorted({a["app_system"] for a in asset_rows} | set(ip_ports.keys()))
        try:
            nvd_rows = self.get_all_nvd_cves()
        except Exception:
            nvd_rows = []
        from layerb_engine import PORT_SERVICE
        report = []
        for ip in ips:
            ports = sorted(ip_ports.get(ip, set()))
            services = sorted({PORT_SERVICE.get(p, "unknown") for p in ports} - {"unknown"})
            cves: List[str] = []
            for svc in services:
                for row in nvd_rows:
                    if svc in (row.get("products") or ""):
                        cves.append(f"{row['cve_id']}(CVSS {row['cvss_score'] or '?'})")
            report.append({
                "ip": ip, "ports": ports, "services": services,
                "cve_count": len(cves), "cves": cves[:10],
            })
        return report

    # ------------------------------------------------------------------
    # 仪表盘（缺失补齐 A4）
    # ------------------------------------------------------------------
