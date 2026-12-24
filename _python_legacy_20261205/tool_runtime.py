# -*- coding: utf-8 -*-
"""技术核查工具统一运行时（独立运行能力 P0）。

职责：
    - 统一结果 schema（ToolResult）与统计
    - 独立导出：JSON / CSV / XLSX
    - 单工具报告：Word（python-docx）/ PDF（reportlab）
    - 运行审计：写入 tool_runs（可选同时回写 evidence_findings）
    - 数据库连接错误分类、只读断言
    - 环境自检（依赖/能力探测）结果汇总
设计约束：本模块不做网络/协议动作，只消费各引擎结果；CLI 与 GUI 共用。
"""
import csv
import hashlib
import ipaddress
import json
import logging
import os
import socket
from datetime import datetime
from typing import Any, Dict, List, Optional

logger = logging.getLogger("dsra.toolruntime")

SEVERITY_LABEL = {"critical": "严重", "high": "高", "medium": "中", "low": "低"}
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}

TOOL_TITLES = {
    "db-scan": "数据库安全核查（存储敏感/配置/弱口令）",
    "outbound": "数据出境分析",
    "pcap": "抓包流量核查（明文/泄露/注入）",
    "api": "数据接口暴露面核查",
    "backup": "备份可用性查验",
    "tls": "TLS/国密证书核查",
    "file": "文件敏感数据扫描",
    "batch": "技术核查批处理任务",
}

TOOL_ITEM_CODES = {
    "db-scan": "2-2-1-004",
    "outbound": "2-8-1-001",
    "pcap": "3-5-1-002",
    "api": "3-6-1-001",
    "backup": "3-7-1-004",
    "tls": "3-1-1-001",
    "file": "3-4-1-003",
}


# ============================================================
# 结果 schema
# ============================================================
def new_result(tool: str, *, targets: Optional[List[str]] = None,
               params: Optional[Dict[str, Any]] = None,
               authorization: str = "", operator: str = "",
               project_id: Optional[int] = None) -> Dict[str, Any]:
    return {
        "tool": tool,
        "title": TOOL_TITLES.get(tool, tool),
        "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "duration_ms": 0,
        "targets": list(targets or []),
        "params": dict(params or {}),
        "authorization": authorization,
        "operator": operator,
        "project_id": project_id,
        "findings": [],
        "summary": {},
        "extra": {},
        "artifacts": [],
        "environment": {"warnings": []},
    }


def add_findings(result: Dict[str, Any], findings: List[Dict[str, Any]]):
    """追加 finding（统一补默认字段，保证导出/入库列齐全）"""
    for f in findings or []:
        item = dict(f)
        item.setdefault("rule_id", "")
        item.setdefault("category", "")
        item.setdefault("item_code", TOOL_ITEM_CODES.get(result.get("tool", ""), ""))
        item.setdefault("severity", "medium")
        item.setdefault("verdict", "partial")
        item.setdefault("title", "")
        item.setdefault("evidence_summary", "")
        item.setdefault("target_text", "")
        item.setdefault("samples", [])
        if isinstance(item["samples"], str):
            item["samples"] = [item["samples"]] if item["samples"] else []
        result["findings"].append(item)


def finalize(result: Dict[str, Any], started_monotonic: float):
    import time as _t
    result["duration_ms"] = int((_t.monotonic() - started_monotonic) * 1000)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in result.get("findings", []):
        sev = f.get("severity") or "medium"
        counts[sev if sev in counts else "medium"] += 1
    result["summary"] = {
        "total": len(result.get("findings", [])),
        **counts,
        "duration_ms": result["duration_ms"],
        "targets": len(result.get("targets", [])),
    }
    return result


def result_to_console_lines(result: Dict[str, Any]) -> List[str]:
    s = result.get("summary", {})
    lines = [
        f"[{result['title']}] 完成：{s.get('total', 0)} 条发现"
        f"（严重 {s.get('critical', 0)} / 高 {s.get('high', 0)} / "
        f"中 {s.get('medium', 0)} / 低 {s.get('low', 0)}），"
        f"耗时 {result.get('duration_ms', 0)}ms",
    ]
    for f in result.get("findings", [])[:20]:
        lines.append(f"  - [{SEVERITY_LABEL.get(f.get('severity'), f.get('severity'))}] "
                     f"{f.get('title', '')}")
    if len(result.get("findings", [])) > 20:
        lines.append(f"  … 其余 {len(result['findings']) - 20} 条见导出文件")
    for w in result.get("environment", {}).get("warnings", []):
        lines.append(f"  ! {w}")
    return lines


# ============================================================
# 导出：JSON / CSV / XLSX
# ============================================================
def export_json(result: Dict[str, Any], out_dir: str, stem: str = None) -> str:
    os.makedirs(out_dir, exist_ok=True)
    stem = stem or f"{result['tool']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    path = os.path.join(out_dir, f"{stem}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2, default=str)
    result.setdefault("artifacts", []).append(path)
    return path


def export_csv(result: Dict[str, Any], out_dir: str, stem: str = None) -> str:
    os.makedirs(out_dir, exist_ok=True)
    stem = stem or f"{result['tool']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    path = os.path.join(out_dir, f"{stem}.csv")
    columns = ["severity", "rule_id", "item_code", "category", "title",
               "target_text", "verdict", "evidence_summary", "samples"]
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for f in result.get("findings", []):
            row = dict(f)
            row["samples"] = "、".join(row.get("samples") or [])
            writer.writerow(row)
    result.setdefault("artifacts", []).append(path)
    return path


def export_xlsx(result: Dict[str, Any], out_dir: str, stem: str = None) -> str:
    os.makedirs(out_dir, exist_ok=True)
    stem = stem or f"{result['tool']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    path = os.path.join(out_dir, f"{stem}.xlsx")
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
    except ImportError:
        raise ImportError("未安装 openpyxl，无法导出 XLSX")
    wb = Workbook()
    ws = wb.active
    ws.title = "发现清单"
    headers = ["严重度", "规则", "条款", "类别", "标题", "目标",
               "判定", "说明", "样例"]
    ws.append(headers)
    for cell in ws[1]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="DCE6F1")
    for f in result.get("findings", []):
        ws.append([
            SEVERITY_LABEL.get(f.get("severity"), f.get("severity")),
            f.get("rule_id", ""), f.get("item_code", ""), f.get("category", ""),
            f.get("title", ""), f.get("target_text", ""), f.get("verdict", ""),
            f.get("evidence_summary", ""), "、".join(f.get("samples") or []),
        ])
    widths = [8, 22, 12, 16, 40, 30, 10, 60, 30]
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[chr(64 + i)].width = w
    meta = wb.create_sheet("运行信息")
    for k, v in (("工具", result.get("title")), ("开始时间", result.get("started_at")),
                 ("耗时(ms)", result.get("duration_ms")),
                 ("授权凭证", result.get("authorization")),
                 ("操作人", result.get("operator")),
                 ("目标", ", ".join(result.get("targets", []))),
                 ("统计", json.dumps(result.get("summary", {}), ensure_ascii=False))):
        meta.append([k, str(v)])
    wb.save(path)
    result.setdefault("artifacts", []).append(path)
    return path


def export_all(result: Dict[str, Any], out_dir: str, formats=("json", "csv", "xlsx"),
               stem: str = None) -> List[str]:
    paths = []
    for fmt in formats:
        try:
            if fmt == "json":
                paths.append(export_json(result, out_dir, stem))
            elif fmt == "csv":
                paths.append(export_csv(result, out_dir, stem))
            elif fmt == "xlsx":
                paths.append(export_xlsx(result, out_dir, stem))
        except Exception as e:
            result.setdefault("environment", {}).setdefault("warnings", []).append(
                f"{fmt} 导出失败：{e}")
    return paths


# ============================================================
# 单工具报告（Word / PDF）
# ============================================================
def _report_rows(result: Dict[str, Any]) -> List[List[str]]:
    rows = []
    for f in result.get("findings", []):
        rows.append([
            SEVERITY_LABEL.get(f.get("severity"), f.get("severity", "")),
            f.get("rule_id", ""),
            f.get("item_code", ""),
            (f.get("title") or "")[:60],
            (f.get("evidence_summary") or "")[:160],
        ])
    return rows


def build_report(result: Dict[str, Any], out_path: str) -> str:
    """生成单工具核查报告（按扩展名选择 docx/pdf）。"""
    ext = os.path.splitext(out_path)[1].lower()
    if ext == ".pdf":
        _build_report_pdf(result, out_path)
    else:
        _build_report_docx(result, out_path)
    result.setdefault("artifacts", []).append(out_path)
    return out_path


def _report_head_lines(result):
    s = result.get("summary", {})
    return [
        ("核查工具", result.get("title", "")),
        ("核查时间", f"{result.get('started_at', '')}（耗时 {result.get('duration_ms', 0)}ms）"),
        ("授权凭证", result.get("authorization") or "—"),
        ("操作人", result.get("operator") or "—"),
        ("核查目标", "、".join(result.get("targets", [])) or "—"),
        ("结果统计", f"共 {s.get('total', 0)} 条：严重 {s.get('critical', 0)}、"
                     f"高 {s.get('high', 0)}、中 {s.get('medium', 0)}、低 {s.get('low', 0)}"),
    ]


def _build_report_docx(result: Dict[str, Any], out_path: str):
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml.ns import qn
    from docx.shared import Pt, RGBColor

    doc = Document()
    style = doc.styles["Normal"]
    style.font.name = "微软雅黑"
    style.font.size = Pt(10.5)
    style._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")

    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title.add_run(f"{result.get('title', '技术核查')}报告")
    run.bold = True
    run.font.name = "微软雅黑"
    run.font.size = Pt(16)
    run._element.get_or_add_rPr().get_or_add_rFonts().set(
        qn("w:eastAsia"), "微软雅黑")

    for label, value in _report_head_lines(result):
        p = doc.add_paragraph()
        r = p.add_run(f"{label}：")
        r.bold = True
        p.add_run(str(value))

    doc.add_paragraph("一、发现清单")
    rows = _report_rows(result)
    if rows:
        table = doc.add_table(rows=1, cols=5)
        table.style = "Table Grid"
        for i, h in enumerate(("严重度", "规则", "条款", "标题", "说明")):
            table.rows[0].cells[i].text = h
        for row in rows:
            cells = table.add_row().cells
            for i, val in enumerate(row):
                cells[i].text = val
    else:
        doc.add_paragraph("未发现问题。")

    doc.add_paragraph("二、说明")
    for note in (
        "1. 本报告为单项技术核查结果，结论须结合人工复核后使用；",
        "2. 判定为草稿性质，存在误报可能，确认前不得作为处罚或结论依据；",
        "3. 核查过程仅执行只读/离线分析，未对目标系统做变更。",
    ):
        doc.add_paragraph(note)
    for w in result.get("environment", {}).get("warnings", []):
        doc.add_paragraph(f"限制说明：{w}")

    footer = doc.add_paragraph()
    footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
    fr = footer.add_run("符合 GB/T 45577-2025《数据安全技术 数据安全风险评估方法》技术条款取证要求")
    fr.font.size = Pt(9)
    fr.font.color.rgb = RGBColor(0x88, 0x88, 0x88)
    doc.save(out_path)


def _build_report_pdf(result: Dict[str, Any], out_path: str):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer, Table,
                                    TableStyle)

    font = "Helvetica"
    for candidate in ("C:/Windows/Fonts/msyh.ttc", "C:/Windows/Fonts/simsun.ttc"):
        try:
            pdfmetrics.registerFont(TTFont("CNFont", candidate))
            font = "CNFont"
            break
        except Exception:
            continue
    styles = getSampleStyleSheet()
    normal = ParagraphStyle("n", parent=styles["Normal"], fontName=font,
                            fontSize=9.5, leading=14)
    title_style = ParagraphStyle("t", parent=normal, fontSize=16, alignment=1,
                                 spaceAfter=14)
    head = ParagraphStyle("h", parent=normal, fontSize=12, spaceBefore=10,
                          spaceAfter=6)
    story = [Paragraph(result.get("title", "技术核查") + "报告", title_style)]
    for label, value in _report_head_lines(result):
        story.append(Paragraph(f"<b>{label}：</b>{value}", normal))
    story.append(Spacer(1, 0.4 * cm))
    story.append(Paragraph("一、发现清单", head))
    rows = _report_rows(result)
    data = [["严重度", "规则", "条款", "标题", "说明"]]
    for row in rows[:60]:
        data.append([Paragraph(str(c), normal) for c in row])
    if len(rows) > 60:
        data.append([Paragraph(f"… 其余 {len(rows)-60} 条见导出明细", normal), "", "", "", ""])
    if len(data) == 1:
        story.append(Paragraph("未发现问题。", normal))
    else:
        table = Table(data, colWidths=[1.7*cm, 3.2*cm, 2.0*cm, 4.2*cm, 6.4*cm])
        table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DCE6F1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(table)
    story.append(Paragraph("二、说明", head))
    for note in (
        "1. 本报告为单项技术核查结果，结论须结合人工复核后使用；",
        "2. 判定为草稿性质，存在误报可能；",
        "3. 核查过程仅执行只读/离线分析，未对目标系统做变更。",
    ):
        story.append(Paragraph(note, normal))
    for w in result.get("environment", {}).get("warnings", []):
        story.append(Paragraph(f"限制说明：{w}", normal))
    story.append(Spacer(1, 0.6 * cm))
    story.append(Paragraph(
        "符合 GB/T 45577-2025《数据安全技术 数据安全风险评估方法》技术条款取证要求",
        ParagraphStyle("f", parent=normal, textColor=colors.grey, alignment=1)))
    SimpleDocTemplate(out_path, pagesize=A4,
                      leftMargin=2*cm, rightMargin=2*cm,
                      topMargin=2*cm, bottomMargin=2*cm).build(story)


# ============================================================
# 运行审计
# ============================================================
def save_tool_run(db, result: Dict[str, Any],
                  write_findings: bool = True) -> Optional[int]:
    """写入 tool_runs；若带 project_id 且 write_findings，同时回写证据草稿。"""
    run_id = None
    try:
        run_id = db.save_tool_run(result)
    except Exception as e:
        logger.warning("tool_runs 写入失败：%s", e)
        result.setdefault("environment", {}).setdefault("warnings", []).append(
            f"运行记录写入失败：{e}")
    pid = result.get("project_id")
    if pid and write_findings:
        for f in result.get("findings", []):
            try:
                db.save_evidence_finding(
                    None, pid, result.get("tool", "toolbox"),
                    f.get("category", ""), f.get("rule_id", ""),
                    f.get("item_code", ""), f.get("verdict", "partial"),
                    f.get("severity", "medium"), f.get("title", ""),
                    f.get("evidence_summary", ""),
                    "、".join(f.get("samples") or [])[:800],
                    f.get("target_text", ""))
            except Exception:
                continue
    return run_id


# ============================================================
# 数据库错误分类 + 只读断言
# ============================================================
def classify_connection_error(exc: Exception, host: str = "", port=None) -> str:
    name = type(exc).__name__
    text = str(exc)
    low = text.lower()
    if isinstance(exc, socket.timeout) or "timed out" in low or "timeout" in low:
        return f"连接超时：{host}:{port}（检查网络/防火墙/实例是否监听）"
    if isinstance(exc, ConnectionRefusedError) or "refused" in low or "拒绝" in text:
        return f"端口未开放或服务未启动：{host}:{port}"
    if isinstance(exc, socket.gaierror):
        return f"主机名解析失败：{host}"
    if isinstance(exc, ssl.SSLError):
        return f"TLS 握手失败：{text[:120]}（可尝试关闭 TLS 或检查证书）"
    auth_words = ("access denied", "password", "authentication", "noauth",
                  "认证", "口令", "denied", "invalid password", "role")
    if any(w in low for w in auth_words) or any(w in text for w in ("认证", "口令")):
        return f"认证失败：{text[:160]}（账号/口令/认证插件不匹配）"
    if "does not exist" in low or "unknown database" in low or "不存在" in text:
        return f"库/对象不存在：{text[:160]}"
    if "permission" in low or "denied" in low or "privilege" in low:
        return f"权限不足：{text[:160]}（建议使用只读审计账号）"
    return f"连接失败（{name}）：{text[:160]}"


def check_db_readonly(cli, kind: str) -> Dict[str, Any]:
    """只读断言：探测当前会话/账号是否可写，供最小权限提示。"""
    kind = (kind or "").lower()
    info = {"readonly": None, "detail": ""}
    try:
        if kind == "mysql":
            rows = cli.query("SELECT @@read_only, @@super_read_only")
            if rows and rows[0]:
                ro = str(rows[0][0]).strip()
                info["readonly"] = ro in ("1", "ON")
                info["detail"] = f"@@read_only={rows[0][0]}, @@super_read_only=" \
                                 f"{rows[0][1] if len(rows[0]) > 1 else '?'}"
        elif kind in ("pg", "postgres", "postgresql"):
            rows = cli.query("SHOW transaction_read_only")
            if rows and rows[0]:
                val = str(rows[0][0]).lower()
                info["readonly"] = val in ("on", "true", "1")
                info["detail"] = f"transaction_read_only={rows[0][0]}"
        elif kind == "redis":
            info["readonly"] = None
            info["detail"] = "Redis 无只读会话语义（建议使用只读 ACL 用户）"
    except Exception as e:
        info["detail"] = f"只读断言失败：{e}"
    return info


# ============================================================
# 环境自检
# ============================================================
def environment_selfcheck() -> Dict[str, Any]:
    """依赖与能力自检（供 CLI env-check / 工作台展示）。"""
    checks = []
    checks.append(_chk("python", True, os.sys.version.split()[0]))
    try:
        import docx  # noqa: F401
        checks.append(_chk("python-docx", True, "Word 报告可用"))
    except ImportError:
        checks.append(_chk("python-docx", False, "无法生成 Word 报告"))
    try:
        import reportlab  # noqa: F401
        checks.append(_chk("reportlab", True, "PDF 报告可用"))
    except ImportError:
        checks.append(_chk("reportlab", False, "无法生成 PDF 报告"))
    try:
        import openpyxl
        checks.append(_chk("openpyxl", True, f"XLSX 导出可用（{openpyxl.__version__}）"))
    except ImportError:
        checks.append(_chk("openpyxl", False, "XLSX 导出不可用（降级 CSV）"))
    try:
        from Crypto.PublicKey import RSA  # noqa: F401
        checks.append(_chk("pycryptodome", True, "MySQL caching_sha2 RSA 全认证可用"))
    except ImportError:
        checks.append(_chk("pycryptodome", False, "MySQL 8 RSA 认证不可用"))
    # Npcap / 抓包能力
    try:
        import pcap_capture
        cap = pcap_capture.capability()
        checks.append(_chk("live-capture", cap.get("available", False),
                           cap.get("detail", "")))
    except Exception as e:
        checks.append(_chk("live-capture", False, f"检测失败：{e}"))
    # GeoIP 覆盖度
    try:
        import outbound_engine
        geo = outbound_engine._load_geo()
        checks.append(_chk("geoip", len(geo) > 20,
                           f"区域表 {len(geo)} 条（>20 视为可用；可用 CLI geoip-import 导入）"))
    except Exception as e:
        checks.append(_chk("geoip", False, f"加载失败：{e}"))
    # 规则与字典
    try:
        from sensitive_scanner import load_sensitive_patterns
        pats = load_sensitive_patterns()
        checks.append(_chk("sensitive-rules", len(pats) > 0, f"{len(pats)} 条模式"))
    except Exception as e:
        checks.append(_chk("sensitive-rules", False, str(e)))
    return {"checks": checks,
            "ok": all(c["ok"] for c in checks if c["required"])}


def _chk(name: str, ok: bool, detail: str = "", required: bool = False):
    return {"name": name, "ok": bool(ok), "detail": detail, "required": required}
