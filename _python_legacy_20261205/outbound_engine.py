# -*- coding: utf-8 -*-
"""数据出境分析（N3，对应 GB/T 45577 2-8 数据出境 / 8.1 出境评估 / 10.1 报送）。

输入：连接/流日志（CSV 或 JSON 行），字段支持常见命名：
    src_ip / dst_ip / port / proto / bytes / app / user
    （也兼容 源IP/目的IP/端口/协议/流量/应用）
输出：出境连接清单（境内→境外）、按目的地区域/应用聚类、高风险目的标记、
    未知名与建议（重要数据出境评估/申报）。区域归属基于内置 CIDR 种子表
    （rules/geoip_cidrs.json 可覆盖/扩展为完整库）。
"""
import csv
import ipaddress
import json
import os
from typing import Any, Dict, List, Optional

# 内置最小区域种子（仅示例常见公共网段，禁用于正式地理定位，
# 正式评估应以客户网络出口清单/商业 GeoIP 库为准；未知一律标 unknown）
DEFAULT_GEO_CIDRS = [
    {"cidr": "8.8.8.0/24", "region": "US", "org": "Google DNS"},
    {"cidr": "13.107.0.0/16", "region": "US", "org": "Microsoft"},
    {"cidr": "52.0.0.0/8", "region": "US", "org": "AWS"},
    {"cidr": "104.16.0.0/12", "region": "US", "org": "Cloudflare"},
    {"cidr": "142.250.0.0/15", "region": "US", "org": "Google"},
    {"cidr": "157.240.0.0/16", "region": "US", "org": "Meta"},
    {"cidr": "31.13.64.0/18", "region": "US", "org": "Meta"},
    {"cidr": "203.104.0.0/16", "region": "JP", "org": "JP sample"},
    {"cidr": "13.124.0.0/16", "region": "KR", "org": "AWS KR"},
    {"cidr": "52.74.0.0/16", "region": "SG", "org": "AWS SG"},
    {"cidr": "18.138.0.0/15", "region": "SG", "org": "AWS SG"},
]

DOMESTIC_MARKERS = ("CN",)
HIGH_RISK_REGIONS = {"US", "JP", "KR", "SG", "HK", "TW"}  # 需重点核查出境评估

FIELD_ALIASES = {
    "src_ip": ("src_ip", "源ip", "源地址", "source", "src", "srcaddr"),
    "dst_ip": ("dst_ip", "目的ip", "目的地址", "destination", "dst", "dstaddr"),
    "port": ("dst_port", "port", "端口", "dstport"),
    "proto": ("proto", "protocol", "协议"),
    "bytes": ("bytes", "流量", "字节数", "size", "bytes_out"),
    "app": ("app", "application", "应用", "系统"),
    "user": ("user", "username", "用户"),
    "domain": ("domain", "host", "hostname", "域名", "sni", "fqdn"),
    "dst_domain": ("dst_domain", "目的域名", "dest_domain"),
}


def load_field_maps(rules_dir: str = None) -> Dict[str, Dict[str, str]]:
    """日志字段映射模板（P1-3）：rules/log_field_maps.json。

    结构：{"模板名": {"源字段名": "标准字段名"}}，标准字段见 FIELD_ALIASES。
    """
    base = rules_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
    path = os.path.join(base, "log_field_maps.json")
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return {k: v for k, v in data.items()
                if isinstance(v, dict) and not k.startswith("_")}
    except (OSError, ValueError):
        return {}


def apply_field_map(row: Dict[str, Any], mapping: Dict[str, str]) -> Dict[str, Any]:
    """按模板把原始字段名重命名为标准字段名。"""
    out = dict(row)
    for src, dst in (mapping or {}).items():
        if src in row and dst and dst not in out:
            out[dst] = row[src]
    return out


def _norm_row(row: Dict[str, Any]) -> Dict[str, Any]:
    low = {str(k).strip().lower(): v for k, v in row.items()}
    out = {}
    for field, aliases in FIELD_ALIASES.items():
        for a in aliases:
            if a in low and low[a] not in (None, ""):
                out[field] = low[a]
                break
        else:
            out[field] = ""
    return out


def _load_geo(rules_dir: str = None) -> List[Dict[str, Any]]:
    table = [dict(x) for x in DEFAULT_GEO_CIDRS]
    base = rules_dir or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "rules")
    path = os.path.join(base, "geoip_cidrs.json")
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                data = data.get("entries") or data.get("cidrs") or []
            if isinstance(data, list):
                table = [x for x in data if isinstance(x, dict) and x.get("cidr")]
        except (OSError, ValueError):
            pass
    # 预编译
    for item in table:
        try:
            item["_net"] = ipaddress.ip_network(item["cidr"], strict=False)
        except (ValueError, KeyError):
            item["_net"] = None
    return [x for x in table if x.get("_net")]


def classify_ip(ip: str, geo_table: List[Dict[str, Any]]) -> Dict[str, Any]:
    """单 IP 归属：私有地址 → internal；命中种子表 → region；否则 unknown/foreign。"""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return {"ip": ip, "region": "invalid", "org": ""}
    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return {"ip": ip, "region": "internal", "org": "私网/内网"}
    for item in geo_table:
        if addr in item["_net"]:
            return {"ip": ip, "region": item.get("region", "unknown"),
                    "org": item.get("org", "")}
    # 未命中：默认视为境外未知（真实环境应装 GeoIP 库）
    return {"ip": ip, "region": "unknown", "org": "未收录（建议导入完整 GeoIP 或出口清单）"}


def load_connections(path: str, field_map: Dict[str, str] = None
                     ) -> List[Dict[str, Any]]:
    """读取连接日志：.json/.jsonl/其余按 CSV。"""
    rows: List[Dict[str, Any]] = []
    ext = os.path.splitext(path)[1].lower()
    if ext in (".json", ".jsonl"):
        with open(path, encoding="utf-8-sig") as fh:
            text = fh.read().strip()
        data = json.loads(text) if ext == ".json" and text.startswith("[") else [
            json.loads(line) for line in text.splitlines() if line.strip()]
        rows = [_norm_row(apply_field_map(r, field_map)) for r in data
                if isinstance(r, dict)]
    else:
        with open(path, encoding="utf-8-sig", newline="") as fh:
            for r in csv.DictReader(fh):
                rows.append(_norm_row(apply_field_map(r, field_map)))
    return rows


def load_domain_map(path: str) -> Dict[str, str]:
    """域名→IP 映射导入（DNS 日志/资产清单）：CSV 列 domain,ip。"""
    mapping: Dict[str, str] = {}
    if not path or not os.path.isfile(path):
        return mapping
    with open(path, encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            low = {str(k).strip().lower(): (v or "").strip() for k, v in row.items()}
            domain = low.get("domain") or low.get("域名") or low.get("host")
            ip = low.get("ip") or low.get("地址") or low.get("ip_address")
            if domain and ip:
                mapping[domain.lower()] = ip
    return mapping


def import_geoip_csv(csv_path: str, out_path: str = None,
                     regions_csv: str = None) -> Dict[str, Any]:
    """GeoIP 导入（P1-3）：支持 (a) cidr,region,org 三列 CSV；
    (b) MaxMind GeoLite2 Country Blocks CSV + Locations CSV（countries_iso_code）。"""
    entries: List[Dict[str, Any]] = []
    with open(csv_path, encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        headers = {h.strip().lower(): h for h in (reader.fieldnames or [])}
        if "cidr" in headers and ("region" in headers or "country" in headers):
            for row in reader:
                low = {k.strip().lower(): v for k, v in row.items()}
                cidr = (low.get("cidr") or "").strip()
                region = (low.get("region") or low.get("country") or "").strip()
                if cidr and region:
                    entries.append({"cidr": cidr, "region": region.upper(),
                                    "org": (low.get("org") or "").strip()})
        elif "network" in headers:
            iso = {}
            if regions_csv and os.path.isfile(regions_csv):
                with open(regions_csv, encoding="utf-8-sig", newline="") as rf:
                    for row in csv.DictReader(rf):
                        low = {k.strip().lower(): v for k, v in row.items()}
                        gid = low.get("geoname_id")
                        code = (low.get("country_iso_code") or "").strip().upper()
                        if gid and code:
                            iso[gid] = code
            for row in reader:
                low = {k.strip().lower(): v for k, v in row.items()}
                network = (low.get("network") or "").strip()
                gid = (low.get("geoname_id") or "").strip()
                code = iso.get(gid, "")
                if network and code:
                    entries.append({"cidr": network, "region": code, "org": ""})
        else:
            raise ValueError("CSV 缺少 cidr/region 或 network 列")
    if not entries:
        raise ValueError("未解析到有效 CIDR 条目")
    out_path = out_path or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "rules", "geoip_cidrs.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    payload = {"_comment": "由 geoip-import 生成；region 为国家/地区代码",
               "entries": entries}
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=1)
    return {"entries": len(entries), "path": out_path}


def analyze_outbound(rows: List[Dict[str, Any]], rules_dir: str = None,
                     cancel_check=None,
                     domain_map: Dict[str, str] = None) -> Dict[str, Any]:
    """分析出境连接，返回 {outbound, by_region, by_app, unknown_count, summary}。"""
    geo = _load_geo(rules_dir)
    outbound: List[Dict[str, Any]] = []
    by_region: Dict[str, Dict[str, Any]] = {}
    by_app: Dict[str, int] = {}
    unknown = 0
    internal = 0
    seen = set()

    for row in rows:
        if cancel_check and cancel_check():
            break
        dst = str(row.get("dst_ip") or "").split(":")[0].strip()
        domain = str(row.get("dst_domain") or row.get("domain") or "").strip()
        if not dst and domain and domain_map:
            dst = domain_map.get(domain.lower(), "")
        if not dst:
            continue
        info = classify_ip(dst, geo)
        region = info["region"]
        if region == "internal":
            internal += 1
            continue
        if region in DOMESTIC_MARKERS:
            continue
        if region == "invalid":
            continue
        if region == "unknown":
            unknown += 1
        key = (row.get("src_ip") or "", dst, str(row.get("port") or ""),
               region, row.get("app") or "")
        if key in seen:
            continue
        seen.add(key)
        outbound.append({
            "src_ip": row.get("src_ip") or "",
            "dst_ip": dst,
            "port": row.get("port") or "",
            "proto": (row.get("proto") or "").upper(),
            "bytes": row.get("bytes") or "",
            "app": row.get("app") or "",
            "user": row.get("user") or "",
            "region": region,
            "org": info.get("org", ""),
            "domain": domain,
            "high_risk": region in HIGH_RISK_REGIONS,
        })
        b = by_region.setdefault(region, {"connections": 0, "apps": set()})
        b["connections"] += 1
        if row.get("app"):
            b["apps"].add(str(row.get("app")))
        if row.get("app"):
            a = str(row.get("app"))
            by_app[a] = by_app.get(a, 0) + 1

    region_rows = [
        {"region": r, "connections": v["connections"],
         "apps": "、".join(sorted(v["apps"])[:6])}
        for r, v in sorted(by_region.items(), key=lambda kv: -kv[1]["connections"])]
    summary = (f"共分析 {len(rows)} 条连接：内网 {internal} 条；"
               f"疑似出境 {len(outbound)} 条（未知归属 {unknown} 条）")
    return {
        "outbound": outbound,
        "by_region": region_rows,
        "by_app": [{"app": k, "connections": v}
                   for k, v in sorted(by_app.items(), key=lambda kv: -kv[1])[:20]],
        "unknown_count": unknown,
        "internal_count": internal,
        "summary": summary,
    }


def outbound_to_findings(result: Dict[str, Any], limit: int = 50) -> List[Dict[str, Any]]:
    """把出境分析结果转为 finding 草稿（2-8 数据出境条款）。"""
    findings = []
    for row in result.get("outbound", [])[:limit]:
        sev = "high" if row.get("high_risk") else "medium"
        if row.get("region") == "unknown":
            sev = "medium"
        findings.append({
            "rule_id": "OUTBOUND-TRAFFIC-001",
            "category": "数据出境",
            "item_code": "2-8-1-001",
            "severity": sev,
            "verdict": "partial",
            "title": f"疑似数据出境连接：{row['dst_ip']}（{row['region']}）",
            "target_text": f"{row['src_ip']} -> {row['dst_ip']}:{row['port']}",
            "evidence_summary": (
                f"检测到境内主机连接境外地址 {row['dst_ip']}（区域 {row['region']}"
                f"{'，组织 ' + row['org'] if row.get('org') else ''}），"
                f"应用 {row.get('app') or '-'}，流量 {row.get('bytes') or '-'}；"
                "需核实是否涉及重要数据/个人信息出境并履行评估与申报义务"
                "（GB/T 45577 2-8 / 第 8 章 / 10.1）。"),
            "samples": [],
        })
    return findings
