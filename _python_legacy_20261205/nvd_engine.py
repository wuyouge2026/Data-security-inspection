# -*- coding: utf-8 -*-
"""
NVD 漏洞库离线导入与查询（缺失补齐 A3，纯标准库实现）

支持两种输入格式（与 Go 版口径一致，仅支持离线导入，无在线同步）：
    1. CVE API 1.1 / NVD feed JSON：{"CVE_Items": [...]}
    2. NVD 2.0 JSON（CVE JSON 5.0）：{"vulnerabilities": [{"cve": {...}}]}

CPE 提取策略：对单条 CVE 记录做递归键扫描，收集所有 `cpe23Uri` /
`cpe` 字符串值——对两种格式及未来扩展格式均稳健。
"""

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple


def _deep_collect(node: Any, keys: Iterable[str], out: List[str]):
    """递归收集 dict/list 中指定键的字符串值（键值也可为字符串列表，如 CVE 5.0 的 cpes）"""
    if isinstance(node, dict):
        for k, v in node.items():
            if k in keys:
                if isinstance(v, str):
                    out.append(v)
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, str):
                            out.append(item)
                        else:
                            _deep_collect(item, keys, out)
                else:
                    _deep_collect(v, keys, out)
            else:
                _deep_collect(v, keys, out)
    elif isinstance(node, list):
        for item in node:
            _deep_collect(item, keys, out)


def _cvss_of_1_1(item: Dict[str, Any]) -> Optional[float]:
    impact = item.get("impact") or {}
    v3 = (impact.get("baseMetricV3") or {}).get("cvssV3") or {}
    try:
        return float(v3.get("baseScore"))
    except (TypeError, ValueError):
        pass
    v2 = (impact.get("baseMetricV2") or {}).get("cvssV2") or {}
    try:
        return float(v2.get("baseScore"))
    except (TypeError, ValueError):
        return None


def _row_from_1_1(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    meta = ((item.get("cve") or {}).get("CVE_data_meta") or {})
    cve_id = meta.get("ID")
    if not cve_id:
        return None
    desc_list = ((item.get("cve") or {}).get("description") or {}).get("description_data") or []
    description = ""
    for d in desc_list:
        if d.get("lang") == "en":
            description = d.get("value") or ""
            break
    published = item.get("publishedDate") or ""
    last_modified = item.get("lastModifiedDate") or ""
    refs: List[str] = []
    for r in (((item.get("cve") or {}).get("references") or {}).get("reference_data") or []):
        if r.get("url"):
            refs.append(r["url"])
    cpes: List[str] = []
    ranges: List[Dict[str, Any]] = []
    _deep_collect(item.get("configurations") or {}, {"cpe23Uri"}, cpes)
    # D14：抽取版本区间字段（1.1 格式 cpe_match 节点）
    def _collect_ranges(node):
        if isinstance(node, dict):
            if "cpe23Uri" in node and any(
                    k in node for k in ("versionStartIncluding", "versionStartExcluding",
                                        "versionEndIncluding", "versionEndExcluding")):
                ranges.append({
                    "cpe": node["cpe23Uri"],
                    "start_including": node.get("versionStartIncluding"),
                    "start_excluding": node.get("versionStartExcluding"),
                    "end_including": node.get("versionEndIncluding"),
                    "end_excluding": node.get("versionEndExcluding"),
                })
            for v in node.values():
                _collect_ranges(v)
        elif isinstance(node, list):
            for v in node:
                _collect_ranges(v)
    _collect_ranges(item.get("configurations") or {})
    return {
        "cve_id": cve_id,
        "description": description,
        "published": published[:10],
        "last_modified": last_modified[:10],
        "cvss_score": _cvss_of_1_1(item),
        "cpes": json.dumps(sorted(set(cpes)), ensure_ascii=False),
        "version_ranges": json.dumps(ranges, ensure_ascii=False),
        "refs": json.dumps(refs[:10], ensure_ascii=False),
    }


def _row_from_2_0(cve: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    cve_id = cve.get("id")
    if not cve_id:
        return None
    description = ""
    for d in (cve.get("descriptions") or []):
        if d.get("lang") == "en":
            description = d.get("value") or ""
            break
    published = (cve.get("published") or "")[:10]
    last_modified = (cve.get("lastModified") or "")[:10]
    cvss = None
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            try:
                cvss = float(arr[0]["cvssData"]["baseScore"])
                break
            except (KeyError, TypeError, ValueError):
                continue
    refs: List[str] = []
    for r in (cve.get("references") or []):
        if r.get("url"):
            refs.append(r["url"])
    cpes: List[str] = []
    _deep_collect(cve, {"cpe23Uri", "cpe", "cpes", "criteria"}, cpes)

    # D14/NVD 2.0：从 configurations.cpeMatch 提取版本区间（按 CPE 关联）
    ranges: List[Dict[str, Any]] = []

    def _walk_nodes(nodes):
        for node in nodes or []:
            for m in node.get("cpeMatch") or []:
                crit = m.get("criteria") or m.get("cpe23Uri")
                if not crit:
                    continue
                rng: Dict[str, Any] = {"cpe": crit}
                mapping = (
                    ("versionStartIncluding", "start_including"),
                    ("versionStartExcluding", "start_excluding"),
                    ("versionEndIncluding", "end_including"),
                    ("versionEndExcluding", "end_excluding"),
                )
                for src, dst in mapping:
                    if m.get(src):
                        rng[dst] = m[src]
                if len(rng) > 1:
                    ranges.append(rng)
            _walk_nodes(node.get("children") or [])

    for cfg in cve.get("configurations") or []:
        _walk_nodes(cfg.get("nodes") or [])

    return {
        "cve_id": cve_id,
        "description": description,
        "published": published,
        "last_modified": last_modified,
        "cvss_score": cvss,
        "cpes": json.dumps(sorted(set(cpes)), ensure_ascii=False),
        "version_ranges": json.dumps(ranges, ensure_ascii=False),
        "refs": json.dumps(refs[:10], ensure_ascii=False),
    }


def import_nvd_file(path: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """解析 NVD 离线文件 → 去重后的 CVE 行 + 警告列表

    Raises:
        ValueError: 文件不可解析 / 不含已知格式
    """
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        data = json.load(f)

    warnings: List[str] = []
    rows: List[Dict[str, Any]] = []
    if isinstance(data, dict) and "CVE_Items" in data:
        for item in data.get("CVE_Items") or []:
            row = _row_from_1_1(item)
            if row:
                rows.append(row)
    elif isinstance(data, dict) and "vulnerabilities" in data:
        for wrap in data.get("vulnerabilities") or []:
            row = _row_from_2_0(wrap.get("cve") or {})
            if row:
                rows.append(row)
    else:
        raise ValueError("无法识别的 NVD 文件格式（支持 CVE API 1.1 与 NVD 2.0 JSON）")

    if not rows:
        warnings.append("文件中未解析出任何 CVE 记录")
    # 按 cve_id 去重（同文件重复条目只保留一条）
    dedup: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        dedup.setdefault(r["cve_id"], r)
    return list(dedup.values()), warnings


_CPE_RE = re.compile(r"cpe:2\.3:([^:]*):([^:]*):([^:]*):([^:]*):([^:]*):([^:]*):([^:]*)(:.*)?")


def products_from_cpes(cpes_json: str) -> str:
    """D15：从 cpes JSON 提取规范化产品名（小写去重，“|”连接，供 SQL 预筛）"""
    try:
        cpes = json.loads(cpes_json or "[]")
    except (ValueError, TypeError):
        return ""
    products = set()
    for cpe in cpes:
        m = _CPE_RE.match(cpe)
        if m:
            products.add((m.group(3) or "").lower())
    return "|".join(sorted(p for p in products if p))


def _version_in_range(version_l: str, rng: Dict[str, Any]) -> bool:
    """D14：按 NVD 区间字段判定版本（start/end including/excluding）"""
    import re as _re
    def _num(v):
        m = _re.match(r"(\d+(?:\.\d+)*)", str(v))
        if not m:
            return None
        return [int(x) for x in m.group(1).split(".")]

    vnum = _num(version_l)
    if vnum is None:
        return True  # 非数字版本无法比较，视为区间内（宁多报交人工）

    def _cmp(a, b):
        n = max(len(a), len(b))
        a = a + [0] * (n - len(a)); b = b + [0] * (n - len(b))
        return (a > b) - (a < b)

    checks = [
        ("start_including", lambda v: _cmp(vnum, v) >= 0),
        ("start_excluding", lambda v: _cmp(vnum, v) > 0),
        ("end_including", lambda v: _cmp(vnum, v) <= 0),
        ("end_excluding", lambda v: _cmp(vnum, v) < 0),
    ]
    for key, predicate in checks:
        bound = rng.get(key)
        if not bound:
            continue
        bnum = _num(bound)
        if bnum is not None and not predicate(bnum):
            return False
    return True


def query_cpe_match(rows: List[Dict[str, Any]], product: str,
                    version: str = "") -> List[Dict[str, Any]]:
    """按产品/版本做 CPE 匹配（cpe:2.3:part:vendor:product:version）

    匹配规则（整改 D14：结构化解析 + 版本区间）：
        - 产品名大小写不敏感子串匹配；
        - 给定版本时：优先按 NVD 区间字段判定；无区间时 CPE 版本
          == 版本，或 CPE 版本为任意值（* / -）；未给版本时仅按产品匹配。
    """
    if not product or not product.strip():
        return []
    product_l = product.strip().lower()
    version_l = (version or "").strip().lower()
    hits: List[Dict[str, Any]] = []
    for row in rows:
        try:
            cpes = json.loads(row.get("cpes") or "[]")
        except (ValueError, TypeError):
            cpes = []
        try:
            ranges = json.loads(row.get("version_ranges") or "[]")
        except (ValueError, TypeError):
            ranges = []
        range_by_cpe = {r.get("cpe"): r for r in ranges if isinstance(r, dict)}
        matched = False
        for cpe in cpes:
            m = _CPE_RE.match(cpe)
            if not m:
                continue
            cpe_product = (m.group(3) or "").lower()
            cpe_version = (m.group(4) or "").lower()
            if product_l not in cpe_product:
                continue
            if version_l:
                rng = range_by_cpe.get(cpe) or {}
                if rng and _version_in_range(version_l, rng):
                    matched = True
                    break
                if not rng and (cpe_version == version_l or cpe_version in ("*", "-")):
                    matched = True
                    break
            else:
                matched = True
                break
        if matched:
            hits.append(row)
    return hits


def cvss_to_hazard(cvss_score) -> Optional[Tuple[int, str]]:
    """D18：CVSS 分数 → GB/T 45577 危害程度赋值建议（1-5）

    映射口径：≥9.0→5(很高)；≥7.0→4(高)；≥4.0→3(较高)；≥2.0→2(中)；否则 1(低)。
    """
    try:
        score = float(cvss_score)
    except (TypeError, ValueError):
        return None
    if score >= 9.0:
        return 5, "很高"
    if score >= 7.0:
        return 4, "高"
    if score >= 4.0:
        return 3, "较高"
    if score >= 2.0:
        return 2, "中"
    return 1, "低"


def import_kev_file(path: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """D16：解析 CISA KEV 离线 JSON → [{cve_id, date_added, ransomware}] + 警告"""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        data = json.load(f)
    if not isinstance(data, dict) or "vulnerabilities" not in data:
        raise ValueError("无法识别的 KEV 文件格式（应为 CISA known exploited vulnerabilities JSON）")
    rows: List[Dict[str, Any]] = []
    for item in data.get("vulnerabilities") or []:
        cve_id = (item.get("cveID") or "").strip()
        if cve_id:
            rows.append({
                "cve_id": cve_id,
                "date_added": item.get("dateAdded") or "",
                "ransomware": bool(item.get("knownRansomware")),
            })
    warnings = [] if rows else ["文件中未解析出 KEV 记录"]
    return rows, warnings


def import_cnvd_file(path: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """D17：解析 CNVD/CNNVD 离线导入文件（JSON 或 CSV）→ CVE 兼容行

    JSON：{"vulns": [{"id": "CNVD-2024-xxxxx", "description": ..., "cvss": ..., "cpe": ...}]}
    CSV：表头 id,description,cvss,cpes（逗号分隔，UTF-8）
    """
    import csv as _csv
    import os
    rows: List[Dict[str, Any]] = []
    warnings: List[str] = []
    if path.lower().endswith(".csv"):
        with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
            for i, record in enumerate(_csv.DictReader(f), 1):
                vid = (record.get("id") or record.get("漏洞编号") or "").strip()
                if not vid:
                    if i == 1:
                        continue
                    continue
                cpes = [c.strip() for c in (record.get("cpes") or record.get("CPE") or "").split("|") if c.strip()]
                rows.append({
                    "cve_id": vid,
                    "description": record.get("description") or record.get("描述") or "",
                    "published": record.get("published") or "",
                    "last_modified": "",
                    "cvss_score": float(record["cvss"]) if record.get("cvss") else None,
                    "cpes": json.dumps(cpes, ensure_ascii=False),
                    "version_ranges": "[]",
                    "refs": "[]",
                })
    else:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
        vulns = data.get("vulns") if isinstance(data, dict) else data
        if not isinstance(vulns, list):
            raise ValueError("无法识别的 CNVD 导入格式")
        for v in vulns:
            vid = (v.get("id") or "").strip()
            if not vid:
                continue
            rows.append({
                "cve_id": vid,
                "description": v.get("description") or "",
                "published": v.get("published") or "",
                "last_modified": "",
                "cvss_score": v.get("cvss"),
                "cpes": json.dumps(v.get("cpes") or [], ensure_ascii=False),
                "version_ranges": "[]",
                "refs": "[]",
            })
    if not rows:
        warnings.append("文件中未解析出漏洞记录")
    return rows, warnings


def verify_rules_pack(rules_dir: str, load_rule_sets) -> List[str]:
    """规则包完整性校验（对齐 Go VerifyRulesPack 语义）

    逐个规则集文件：JSON 可解析 + 必备字段齐全 + 规则结构合法。

    Args:
        rules_dir: 规则目录
        load_rule_sets: tech_check_engine.load_rule_sets（避免循环依赖注入）

    Returns:
        List[str]: 问题清单（空列表 = 校验通过）
    """
    import os
    issues: List[str] = []
    if not os.path.isdir(rules_dir):
        return [f"规则目录不存在：{rules_dir}"]

    try:
        rule_sets = load_rule_sets(rules_dir)
    except Exception as e:
        return [f"规则集加载失败：{e}"]

    valid_rule_types = {"kv", "contains", "table_rows", "sql", "log"}
    seen_ids: set = set()
    for rs in rule_sets:
        name = rs.get("name") or "(未命名规则集)"
        if not rs.get("version"):
            issues.append(f"规则集 [{name}] 缺少 version 字段")
        rules = rs.get("rules")
        if not isinstance(rules, list) or not rules:
            issues.append(f"规则集 [{name}] 无 rules 或 rules 非列表")
            continue
        for r in rules:
            rid = r.get("rule_id") or r.get("id") or "(无ID)"
            if rid in seen_ids:
                issues.append(f"规则集 [{name}] 规则ID重复：{rid}")
            seen_ids.add(rid)
            rtype = r.get("type")
            if rtype not in valid_rule_types:
                issues.append(f"规则集 [{name}] 规则 {rid} 的 type 非法：{rtype}")

    # 目录里的 JSON 文件应全部被加载（发现无法解析的文件）
    loaded_files = {rs.get("_source_file") for rs in rule_sets if rs.get("_source_file")}
    for fn in sorted(os.listdir(rules_dir)):
        if not fn.lower().endswith(".json"):
            continue
        if fn in loaded_files:
            continue
        fpath = os.path.join(rules_dir, fn)
        try:
            with open(fpath, "r", encoding="utf-8") as fh:
                json.load(fh)
        except Exception as e:
            issues.append(f"规则文件 {fn} 无法解析：{e}")
    return issues
