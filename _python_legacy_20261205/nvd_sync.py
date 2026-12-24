# -*- coding: utf-8 -*-
"""NVD 在线同步（漏洞库更新）。

面向 DSRA 单机场景：按"检测到的服务/组件"定向拉取 NVD 2.0 数据（virtualMatchString），
写入本地 nvd_cves（含 CPE 与版本区间），并支持 KEV 在野利用标注。

限速：NVD 无 API Key 约 5 次/30 秒；默认请求间隔 6.5s，可 --api-key 后调小。
"""
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_DELAY = 6.5
RETRY_WAITS = (7.0, 14.0, 21.0)

# 与 DSRA 服务识别/资产台账常见组件对齐（vendor:product CPE 前缀）
DEFAULT_PRODUCT_SPECS: List[Dict[str, str]] = [
    {"label": "nginx", "cpe": "cpe:2.3:a:f5:nginx"},
    {"label": "nginx(legacy)", "cpe": "cpe:2.3:a:nginx:nginx"},
    {"label": "Apache HTTP Server", "cpe": "cpe:2.3:a:apache:http_server"},
    {"label": "Apache Tomcat", "cpe": "cpe:2.3:a:apache:tomcat"},
    {"label": "Log4j", "cpe": "cpe:2.3:a:apache:log4j"},
    {"label": "MySQL", "cpe": "cpe:2.3:a:oracle:mysql"},
    {"label": "MySQL(legacy)", "cpe": "cpe:2.3:a:mysql:mysql"},
    {"label": "PostgreSQL", "cpe": "cpe:2.3:a:postgresql:postgresql"},
    {"label": "Redis", "cpe": "cpe:2.3:a:redis:redis"},
    {"label": "OpenSSL", "cpe": "cpe:2.3:a:openssl:openssl"},
    {"label": "Spring Framework", "cpe": "cpe:2.3:a:vmware:spring_framework"},
]

_CTX = ssl.create_default_context()


def _fetch(cpe: str, start_index: int, page_size: int, timeout: float,
           api_key: str = "") -> Dict[str, Any]:
    params = {
        "virtualMatchString": cpe,
        "resultsPerPage": min(int(page_size), 2000),
        "startIndex": max(0, int(start_index)),
    }
    url = API_URL + "?" + urllib.parse.urlencode(params, safe=":*")
    headers = {"User-Agent": "DSRA-NVD-Sync/1.0"}
    if api_key:
        headers["apiKey"] = api_key
    last_err = None
    for attempt in range(len(RETRY_WAITS) + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout, context=_CTX) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code in (403, 429, 503) and attempt < len(RETRY_WAITS):
                time.sleep(RETRY_WAITS[attempt])
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = e
            if attempt < len(RETRY_WAITS):
                time.sleep(RETRY_WAITS[attempt])
                continue
            raise
    raise last_err  # pragma: no cover


def sync_products(db, products: List[Dict[str, str]] = None, *,
                  limit_per_product: int = 400, page_size: int = 200,
                  delay: float = DEFAULT_DELAY, timeout: float = 30.0,
                  api_key: str = "", progress=None,
                  cancel_check=None) -> List[Dict[str, Any]]:
    """按 CPE 前缀同步 NVD → 本地库。

    Returns:
        [{label, cpe, total, fetched, inserted, error}]
    """
    from nvd_engine import _row_from_2_0

    specs = products or DEFAULT_PRODUCT_SPECS
    stats: List[Dict[str, Any]] = []
    first = True
    for spec in specs:
        if cancel_check and cancel_check():
            break
        label, cpe = spec.get("label") or spec.get("cpe"), spec["cpe"]
        stat = {"label": label, "cpe": cpe, "total": 0, "fetched": 0,
                "inserted": 0, "error": ""}
        try:
            start = 0
            while stat["fetched"] < limit_per_product:
                if not first and delay > 0:
                    time.sleep(delay)
                first = False
                if progress:
                    progress(f"同步 {label}（已取 {stat['fetched']} 条）")
                data = _fetch(cpe, start, page_size, timeout, api_key)
                vulns = data.get("vulnerabilities") or []
                stat["total"] = int(data.get("totalResults") or 0)
                rows = []
                for wrap in vulns:
                    row = _row_from_2_0(wrap.get("cve") or {})
                    if row:
                        rows.append(row)
                if rows:
                    stat["inserted"] += db.import_nvd_cves(rows, update=True)
                stat["fetched"] += len(vulns)
                if len(vulns) < page_size:
                    break
                start += page_size
        except Exception as e:
            stat["error"] = str(e)[:200]
        stats.append(stat)
        if progress:
            progress(f"{label}：总 {stat['total']}，取 {stat['fetched']}，"
                     f"新增 {stat['inserted']}" + (f"，错误 {stat['error']}" if stat["error"] else ""))
    return stats


def import_kev(db, path: str) -> Dict[str, Any]:
    """导入 CISA KEV：已在库 CVE 打标，库外插入占位行。"""
    from nvd_engine import import_kev_file
    entries, warnings = import_kev_file(path)
    marked = db.mark_kev(entries) if entries else 0
    return {"entries": len(entries), "marked": marked, "warnings": warnings}


def import_nvd_offline(db, path: str) -> Dict[str, Any]:
    from nvd_engine import import_nvd_file
    rows, warnings = import_nvd_file(path)
    inserted = db.import_nvd_cves(rows) if rows else 0
    return {"rows": len(rows), "inserted": inserted, "warnings": warnings}


def import_cnvd_offline(db, path: str) -> Dict[str, Any]:
    from nvd_engine import import_cnvd_file
    rows, warnings = import_cnvd_file(path)
    inserted = db.import_nvd_cves(rows) if rows else 0
    return {"rows": len(rows), "inserted": inserted, "warnings": warnings}
