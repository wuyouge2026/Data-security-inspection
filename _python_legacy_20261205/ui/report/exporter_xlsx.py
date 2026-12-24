# -*- coding: utf-8 -*-
"""评估报告 Excel 导出（G）：多工作表 + 模板信息 + 证据/资产明细。

与 Word/PDF 导出器同源数据（report_data），补充证据发现与资产台账明细分页。
"""
import os
from datetime import datetime
from typing import Any, Dict, List

from report_templates.data_security_report_template import DISCLAIMER


def _sheet(wb, title: str, headers: List[str], rows: List[List[Any]],
           widths: List[int] = None):
    from openpyxl.styles import Font, PatternFill

    ws = wb.create_sheet(title)
    ws.append(headers)
    for cell in ws[1]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="DCE6F1")
    for row in rows:
        ws.append(row)
    for i, width in enumerate(widths or [], 1):
        ws.column_dimensions[chr(64 + i)].width = width
    ws.freeze_panes = "A2"
    return ws


def export_report_xlsx(report_data: dict, file_path: str, *,
                       db=None, current_project_id=None,
                       template: dict = None) -> str:
    from openpyxl import Workbook

    tpl = template or {}
    project = report_data.get("project") or {}
    wb = Workbook()
    cover = wb.active
    cover.title = "封面信息"
    info = [
        ("报告名称", "网络数据安全风险评估报告"),
        ("项目名称", project.get("name", "")),
        ("评估单位", project.get("organization", "")),
        ("所属行业", project.get("industry", "")),
        ("评估周期", f"{project.get('assessment_start_date', '—')} 至 "
                     f"{project.get('assessment_end_date', '—')}"),
        ("数据安全负责人", project.get("data_security_officer", "")),
        ("编制日期", datetime.now().strftime("%Y年%m月%d日")),
    ]
    if tpl.get("org_name"):
        info.append(("编制单位", tpl["org_name"]))
    if tpl.get("contact"):
        info.append(("联系方式", tpl["contact"]))
    cover.append(["项目", "内容"])
    for cell in cover[1]:
        from openpyxl.styles import Font, PatternFill
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="DCE6F1")
    for label, value in info:
        cover.append([label, value])
    cover.column_dimensions["A"].width = 20
    cover.column_dimensions["B"].width = 60

    risks = report_data.get("risks") or []
    risk_keys = ["risk_dimension", "risk_category", "risk_description",
                 "risk_source", "risk_type", "affected_assets"]
    risk_keys = [k for k in risk_keys if any(k in r for r in risks)] or ["risk_description"]
    _sheet(wb, "风险清单", ["维度", "类别", "描述", "来源", "类型", "影响资产"][:len(risk_keys)],
           [[r.get(k, "") for k in risk_keys] for r in risks],
           widths=[12, 16, 60, 20, 14, 30][:len(risk_keys)])

    findings = []
    if db is not None and current_project_id:
        try:
            findings = db.get_evidence_findings(current_project_id, status="confirmed")
        except Exception:
            findings = []
    _sheet(wb, "证据发现",
           ["严重度", "规则", "条款", "标题", "目标", "说明"],
           [[f.get("severity", ""), f.get("rule_id", ""), f.get("item_code", ""),
             f.get("title", ""), f.get("target_text", ""),
             (f.get("evidence_summary") or "")[:300]] for f in findings],
           widths=[10, 24, 12, 40, 30, 60])

    assets = report_data.get("data_asset_structured") or []
    _sheet(wb, "结构化资产",
           ["应用系统", "数据库", "表", "字段", "字段说明"],
           [[a.get("app_system", ""), a.get("database_name", ""),
             a.get("table_name", ""), a.get("field_name", ""),
             a.get("field_description", "")] for a in assets],
           widths=[18, 18, 24, 24, 30])

    systems = report_data.get("business_systems") or []
    if systems:
        keys = [k for k in ("system_name", "name", "system_type", "description")
                if any(k in s for s in systems)]
        _sheet(wb, "业务系统", ["名称", "类型", "说明"][:max(1, len(keys))],
               [[s.get(k, "") for k in (keys or ["name"])] for s in systems],
               widths=[30, 20, 60][:max(1, len(keys))])

    stats = report_data.get("interview_stats") or {}
    if isinstance(stats, dict) and stats:
        _sheet(wb, "访谈统计", ["指标", "数值"],
               [[k, v] for k, v in stats.items()], widths=[30, 20])

    if isinstance(DISCLAIMER, dict):
        _disc_text = DISCLAIMER.get("content") or DISCLAIMER.get("title") or ""
    else:
        _disc_text = str(DISCLAIMER or "")
    _sheet(wb, "报告声明", ["说明"], [[_disc_text]] if _disc_text else [[""]],
           widths=[100])

    os.makedirs(os.path.dirname(os.path.abspath(file_path)) or ".", exist_ok=True)
    wb.save(file_path)
    return os.path.abspath(file_path)
