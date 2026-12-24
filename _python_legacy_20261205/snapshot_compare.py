# -*- coding: utf-8 -*-
"""评估基线对比（D：记录级差异 + Excel 导出）。

与 N9 快照（计数差异）互补：
    - collect_records：抽取风险/证据发现/结构化资产/技术核查四类记录
    - diff_records：按自然键比对，输出新增/删除/变更
    - write_compare_xlsx：概览 + 新增 + 删除 + 变更 四个工作表
"""
import json
from typing import Any, Callable, Dict, List, Tuple

SECTION_TITLES = {
    "risks": "风险记录",
    "findings": "证据发现",
    "assets": "结构化资产",
    "tech": "技术核查结果",
}

NATURAL_KEYS: Dict[str, Tuple[str, ...]] = {
    "risks": ("risk_dimension", "risk_category", "risk_description"),
    "findings": ("source_type", "rule_id", "target_text"),
    "assets": ("app_system", "table_name", "field_name"),
    "tech": ("check_type", "file_name", "file_hash"),
}


def _rows(db, sql: str, project_id: int, limit: int) -> List[Dict[str, Any]]:
    with db._conn_ctx() as conn:
        rows = conn.execute(sql, (project_id, limit)).fetchall()
    return [dict(r) for r in rows]


def collect_records(db, project_id: int, limit: int = 1000) -> Dict[str, Any]:
    """抽取项目记录快照（用于基线对比存储）。"""
    return {
        "risks": _rows(db,
                       "SELECT id, risk_dimension, risk_category, risk_description, "
                       "risk_source FROM risks WHERE project_id = ? "
                       "ORDER BY id LIMIT ?", project_id, limit),
        "findings": _rows(db,
                          "SELECT id, source_type, rule_id, item_code, severity, title, "
                          "target_text, status FROM evidence_findings "
                          "WHERE project_id = ? ORDER BY id LIMIT ?",
                          project_id, limit),
        "assets": _rows(db,
                        "SELECT id, app_system, database_name, table_name, field_name, "
                        "field_description FROM data_asset_structured "
                        "WHERE project_id = ? ORDER BY id LIMIT ?",
                        project_id, limit),
        "tech": _rows(db,
                      "SELECT id, check_type, file_name, file_hash, summary, "
                      "review_status FROM tech_check_results "
                      "WHERE project_id = ? ORDER BY id LIMIT ?",
                      project_id, limit),
    }


def _key(section: str, record: Dict[str, Any]) -> Tuple:
    """优先用 id（跨快照稳定），缺失时退回自然键。"""
    if record.get("id") is not None:
        return ("id", str(record["id"]))
    fields = NATURAL_KEYS.get(section, ())
    return tuple(str(record.get(f, "") or "") for f in fields)


def diff_records(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """记录级差异：{sections: {name: {added, removed, changed}}, summary}。"""
    sections: Dict[str, Any] = {}
    summary = {"added": 0, "removed": 0, "changed": 0}
    for section, title in SECTION_TITLES.items():
        old_items = list((old or {}).get(section) or [])
        new_items = list((new or {}).get(section) or [])
        old_map = {_key(section, r): r for r in old_items}
        new_map = {_key(section, r): r for r in new_items}
        added = [new_map[k] for k in new_map if k not in old_map]
        removed = [old_map[k] for k in old_map if k not in new_map]
        changed = []
        for k in new_map:
            if k in old_map and new_map[k] != old_map[k]:
                changed.append({"old": old_map[k], "new": new_map[k]})
        sections[section] = {
            "title": title, "added": added, "removed": removed,
            "changed": changed,
        }
        summary["added"] += len(added)
        summary["removed"] += len(removed)
        summary["changed"] += len(changed)
    return {"sections": sections, "summary": summary}


def _flatten(record: Dict[str, Any], section: str) -> List[str]:
    fields = list(NATURAL_KEYS.get(section, ())) + [
        k for k in ("severity", "status", "title", "summary", "review_status",
                    "risk_source", "field_description", "database_name")
        if k in record]
    out = []
    for f in fields:
        value = record.get(f)
        out.append("" if value is None else str(value))
    return out


def write_compare_xlsx(diff: Dict[str, Any], path: str,
                       headers: List[str] = None) -> str:
    """导出差异到 Excel（概览 / 新增 / 删除 / 变更）。"""
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill

    wb = Workbook()
    ws = wb.active
    ws.title = "概览"
    ws.append(["分区", "新增", "删除", "变更"])
    for cell in ws[1]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="DCE6F1")
    for section, data in diff["sections"].items():
        ws.append([data["title"], len(data["added"]), len(data["removed"]),
                   len(data["changed"])])
    s = diff["summary"]
    ws.append(["合计", s["added"], s["removed"], s["changed"]])
    ws.column_dimensions["A"].width = 16

    def _sheet(name: str, rows: List[Tuple[str, List[str]]], cols: List[str]):
        sheet = wb.create_sheet(name)
        sheet.append(["分区"] + cols)
        for cell in sheet[1]:
            cell.font = Font(bold=True)
            cell.fill = PatternFill("solid", fgColor="DCE6F1")
        for section, values in rows:
            sheet.append([SECTION_TITLES.get(section, section)] + values)
        for i in range(1, len(cols) + 2):
            sheet.column_dimensions[chr(64 + i)].width = 26

    # 统一列（按需扩展的公共字段）
    cols = ["维度/来源", "类别/规则", "描述/标题", "目标/字段", "等级/状态"]
    added_rows, removed_rows, changed_rows = [], [], []
    for section, data in diff["sections"].items():
        for rec in data["added"]:
            added_rows.append((section, _flatten(rec, section)))
        for rec in data["removed"]:
            removed_rows.append((section, _flatten(rec, section)))
        for pair in data["changed"]:
            changed_rows.append((section,
                                 _flatten(pair["old"], section)
                                 + _flatten(pair["new"], section)))
    _sheet("新增", added_rows, cols)
    _sheet("删除", removed_rows, cols)
    _sheet("变更(旧→新)", changed_rows, cols * 2)
    wb.save(path)
    return path
