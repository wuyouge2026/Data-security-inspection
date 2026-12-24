# -*- coding: utf-8 -*-
"""通信矩阵（H）：资产 × 服务 × 接口 × 数据库 关系矩阵与静态导出。

数据来源（均为本地已有数据，无需流量采集）：
    - 层次B/技术核查 findings（host:port、服务横幅）
    - 接口台账 data/api_inventory/project_<id>.json
    - 项目数据库凭据（host/kind）
    - 数据资产台账（应用系统/表/字段）
输出：
    - rows：矩阵行（应用/主机/服务/接口/数据库/数据量/风险）
    - edges：关系边（应用→主机、主机→服务、主机→接口、主机→数据库）
    - write_matrix_xlsx：资产矩阵 / 关系边 两个工作表
"""
import json
import os
import re
from collections import defaultdict
from typing import Any, Dict, List

HOST_PORT_RE = re.compile(r"^([0-9a-fA-F:.]+):(\d+)$")
RISK_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "": 0}


def _risk_max(a: str, b: str) -> str:
    return a if RISK_ORDER.get(a, 0) >= RISK_ORDER.get(b, 0) else b


def _load_api_inventory(project_id: int) -> List[Dict[str, Any]]:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "data", "api_inventory", f"project_{project_id}.json")
    if not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return [d for d in data if isinstance(d, dict)]
    except (OSError, ValueError):
        return []


def build_matrix(db, project_id: int) -> Dict[str, Any]:
    hosts: Dict[str, Dict[str, Any]] = {}

    def _host(ip: str) -> Dict[str, Any]:
        return hosts.setdefault(ip, {
            "ip": ip, "services": set(), "ports": set(), "apis": 0,
            "api_high": 0, "db_kinds": set(), "risk": "",
        })

    # 1) 扫描/技术核查 findings
    try:
        findings = db.get_evidence_findings(project_id)
    except Exception:
        findings = []
    for f in findings:
        target = str(f.get("target_text") or "")
        m = HOST_PORT_RE.match(target)
        if not m:
            continue
        ip, port = m.group(1), int(m.group(2))
        h = _host(ip)
        h["ports"].add(port)
        rule = str(f.get("rule_id") or "")
        if rule.startswith("LB-BANNER-"):
            h["services"].add(rule.replace("LB-BANNER-", ""))
        elif rule.startswith("LB-PORT-"):
            h["services"].add(f"port-{port}")
        h["risk"] = _risk_max(h["risk"], str(f.get("severity") or ""))

    # 2) 接口台账
    for item in _load_api_inventory(project_id):
        host = str(item.get("host") or "")
        if not host:
            continue
        ip = re.sub(r"^https?://", "", host).split("/")[0].split(":")[0]
        h = _host(ip)
        h["apis"] += 1
        if item.get("risk_level") == "high":
            h["api_high"] += 1
        h["risk"] = _risk_max(h["risk"], {"high": "high", "medium": "medium",
                                          "low": "low"}.get(
            item.get("risk_level"), ""))

    # 3) 数据库凭据
    try:
        creds = db.list_db_credentials(project_id)
    except Exception:
        creds = []
    for c in creds:
        h = _host(str(c.get("host") or ""))
        if c.get("port"):
            h["ports"].add(int(c["port"]))
        h["db_kinds"].add(str(c.get("kind") or ""))

    # 4) 数据资产台账（应用 → 主机 关联：按应用名匹配主机标签，缺省汇总）
    try:
        assets = db.get_data_asset_structured(project_id)
    except Exception:
        assets = []
    app_stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"tables": set(), "fields": 0})
    for a in assets:
        app = str(a.get("app_system") or "未标注应用")
        app_stats[app]["tables"].add((a.get("table_name") or ""))
        if a.get("field_name"):
            app_stats[app]["fields"] += 1

    rows: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    for app, stat in app_stats.items():
        rows.append({
            "应用/系统": app,
            "主机": "、".join(sorted({h for h in hosts}))[:200] or "—",
            "服务/端口": f"{len(stat['tables'])} 张表",
            "接口数": "—",
            "数据库": "—",
            "数据表/字段": f"{len(stat['tables'])}/{stat['fields']}",
            "风险": "—",
        })
        edges.append({"source": app, "target": "数据库资产", "type": "持有"})

    for ip, h in sorted(hosts.items()):
        rows.append({
            "应用/系统": "—",
            "主机": ip,
            "服务/端口": "、".join(sorted(h["services"]))[:120] or
                          "、".join(str(p) for p in sorted(h["ports"]))[:120] or "—",
            "接口数": f"{h['apis']}（高 {h['api_high']}）" if h["apis"] else "—",
            "数据库": "、".join(sorted(h["db_kinds"])) or "—",
            "数据表/字段": "—",
            "风险": h["risk"] or "—",
        })
        for port in sorted(h["ports"]):
            edges.append({"source": ip, "target": f"{ip}:{port}",
                          "type": "服务端口"})
        for kind in sorted(h["db_kinds"]):
            edges.append({"source": ip, "target": f"{kind} 数据库",
                          "type": "数据库连接"})
        if h["apis"]:
            edges.append({"source": ip, "target": "接口资产", "type": "暴露接口"})

    return {
        "rows": rows,
        "edges": edges,
        "summary": (f"通信矩阵：{len(hosts)} 台主机、{len(app_stats)} 个应用、"
                    f"{len(rows)} 行、{len(edges)} 条关系"),
    }


def write_matrix_xlsx(matrix: Dict[str, Any], path: str) -> str:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill

    wb = Workbook()
    ws = wb.active
    ws.title = "资产矩阵"
    headers = ["应用/系统", "主机", "服务/端口", "接口数", "数据库",
               "数据表/字段", "风险"]
    ws.append(headers)
    for cell in ws[1]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="DCE6F1")
    for row in matrix.get("rows", []):
        ws.append([row.get(h, "") for h in headers])
    for i, width in enumerate([24, 24, 40, 16, 18, 18, 10], 1):
        ws.column_dimensions[chr(64 + i)].width = width
    ws.freeze_panes = "A2"

    ws2 = wb.create_sheet("关系边")
    ws2.append(["源", "目标", "关系"])
    for cell in ws2[1]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="DCE6F1")
    for edge in matrix.get("edges", []):
        ws2.append([edge.get("source", ""), edge.get("target", ""),
                    edge.get("type", "")])
    for i, width in enumerate([30, 30, 18], 1):
        ws2.column_dimensions[chr(64 + i)].width = width

    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    wb.save(path)
    return os.path.abspath(path)
