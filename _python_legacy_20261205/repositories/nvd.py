# -*- coding: utf-8 -*-
"""NVD/CNVD 漏洞库仓储（导入/查询/KEV 标注）

O6 拆分：方法体自 database.py 原样迁入（Mixin 组合，行为不变）。
依赖的连接管理/锁/迁移由 repositories.base.DatabaseCore 提供（运行时经 MRO 解析）。
"""
import logging
from typing import Any, Dict, List


logger = logging.getLogger("dsra.database")


class NvdRepoMixin:


    def import_nvd_cves(self, rows: List[Dict[str, Any]],
                        user_id: int = None, update: bool = False) -> int:
        """批量写入 NVD/CNVD CVE（cve_id 去重，INSERT OR IGNORE）

        整改 D15：同步写入规范化产品列（小写去重，供 SQL 预筛）。
        整改 D14：同步写入 version_ranges（版本区间，供区间判定）。

        Args:
            rows: [{cve_id, description, published, last_modified, cvss_score,
                    cpes, version_ranges, refs}]
        """
        inserted = 0
        try:
            from nvd_engine import products_from_cpes
        except Exception:
            products_from_cpes = None
        with self._conn_ctx() as conn:
            for r in rows:
                products = products_from_cpes(r.get("cpes")) if products_from_cpes else ""
                sql = (
                    "INSERT OR IGNORE INTO nvd_cves (cve_id, description, published, "
                    "last_modified, cvss_score, cpes, refs, imported_by, "
                    "products, version_ranges) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    if not update else
                    "INSERT INTO nvd_cves (cve_id, description, published, "
                    "last_modified, cvss_score, cpes, refs, imported_by, "
                    "products, version_ranges) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(cve_id) DO UPDATE SET description=excluded.description, "
                    "published=excluded.published, last_modified=excluded.last_modified, "
                    "cvss_score=excluded.cvss_score, cpes=excluded.cpes, "
                    "refs=excluded.refs, products=excluded.products, "
                    "version_ranges=excluded.version_ranges")
                cursor = conn.execute(
                    sql,
                    (r.get("cve_id"), r.get("description"), r.get("published"),
                     r.get("last_modified"), r.get("cvss_score"),
                     r.get("cpes"), r.get("refs"), user_id,
                     products, r.get("version_ranges") or "[]"),
                )
                inserted += cursor.rowcount
        return inserted


    def count_nvd_cves(self) -> int:
        with self._conn_ctx() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM nvd_cves").fetchone()
            return row["c"]


    def get_all_nvd_cves(self, product: str = None) -> List[Dict[str, Any]]:
        """读取全部 CVE；给定产品时按规范化产品列预筛（整改 D15）"""
        with self._conn_ctx() as conn:
            if product:
                rows = conn.execute(
                    "SELECT * FROM nvd_cves WHERE products LIKE ? ORDER BY cve_id",
                    (f"%{product.lower()}%",),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM nvd_cves ORDER BY cve_id").fetchall()
        return [dict(r) for r in rows]


    def mark_kev(self, entries: List[Dict[str, Any]]) -> int:
        """D16：KEV（在野利用）标注——已有 CVE 打标，库外记录插入占位行

        Args:
            entries: [{cve_id, date_added, ransomware}]
        """
        marked = 0
        with self._conn_ctx() as conn:
            for e in entries:
                cursor = conn.execute(
                    "UPDATE nvd_cves SET kev = 1 WHERE cve_id = ?", (e["cve_id"],))
                if cursor.rowcount == 0:
                    desc = "CISA KEV 在野利用漏洞"
                    if e.get("date_added"):
                        desc += f"（dateAdded={e['date_added']}）"
                    if e.get("ransomware"):
                        desc += "，已知勒索软件利用"
                    conn.execute(
                        "INSERT OR IGNORE INTO nvd_cves (cve_id, description, kev) "
                        "VALUES (?, ?, 1)", (e["cve_id"], desc))
                marked += 1
        return marked
