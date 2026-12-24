# -*- coding: utf-8 -*-
"""检查策略与合规模板（E：.policy 导入导出 + 模板库）。

策略文件（JSON）用于现场在不改代码的情况下调整检测行为：
    ports / probe_level / db.sampling / db.weak / api.level / pcap.max_packets /
    threat.disabled_rules / sensitive.disabled_rules
"""
import json
import os
from typing import Any, Dict, List, Optional

FORMAT = "dsra-policy"
VERSION = "1.0"

DEFAULT_POLICY: Dict[str, Any] = {
    "format": FORMAT,
    "version": VERSION,
    "name": "默认策略",
    "industry": "通用",
    "ports": "22, 80, 443, 3306, 5432, 6379, 8080, 8443, 9200, 27017",
    "probe_level": "standard",
    "db": {"sampling": {"max_tables": 50, "max_rows": 20},
           "weak": False, "concurrency": 4},
    "api": {"level": "standard", "concurrency": 3, "delay": 0.3},
    "pcap": {"max_packets": 200000, "reassembly": True},
    "sensitive": {"disabled_rules": []},
    "threat": {"disabled_rules": [], "windows": {}},
}

BUILTIN_TEMPLATES: List[Dict[str, Any]] = [
    dict(DEFAULT_POLICY),
    {
        **DEFAULT_POLICY, "name": "金融行业（严格）", "industry": "金融",
        "ports": "22, 443, 3306, 5432, 6379, 8080, 8443, 1433, 1521, 27017",
        "probe_level": "deep",
        "db": {"sampling": {"max_tables": 200, "max_rows": 50},
               "weak": True, "concurrency": 4},
        "api": {"level": "deep", "concurrency": 2, "delay": 0.5},
        "threat": {"disabled_rules": [],
                   "windows": {"window_seconds": 30,
                               "port_scan_distinct_ports": 10}},
    },
    {
        **DEFAULT_POLICY, "name": "政务/等保（合规口径）", "industry": "政务",
        "probe_level": "standard",
        "db": {"sampling": {"max_tables": 100, "max_rows": 20},
               "weak": False, "concurrency": 2},
        "api": {"level": "standard", "concurrency": 2, "delay": 0.5},
        "threat": {"disabled_rules": [],
                   "windows": {"window_seconds": 60,
                               "brute_force_threshold": 5}},
    },
]

SENSITIVE_DISABLED_IMPACT = "禁用敏感规则会降低 3-4/4-5 条款取证覆盖"


def list_templates() -> List[Dict[str, Any]]:
    return [json.loads(json.dumps(t)) for t in BUILTIN_TEMPLATES]


def load_policy(path: str = None) -> Dict[str, Any]:
    if not path:
        return json.loads(json.dumps(DEFAULT_POLICY))
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return validate_policy(data)


def validate_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(policy, dict):
        raise ValueError("策略必须是 JSON 对象")
    merged = json.loads(json.dumps(DEFAULT_POLICY))
    for key, value in policy.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key].update(value)
        else:
            merged[key] = value
    if merged.get("format") not in (FORMAT, None):
        raise ValueError(f"策略格式标识不支持：{merged.get('format')}")
    merged["format"] = FORMAT
    merged["version"] = VERSION
    if merged.get("probe_level") not in ("passive", "standard", "deep"):
        merged["probe_level"] = "standard"
    try:
        merged["db"]["sampling"]["max_tables"] = max(
            1, int(merged["db"]["sampling"].get("max_tables", 50)))
        merged["db"]["sampling"]["max_rows"] = max(
            1, int(merged["db"]["sampling"].get("max_rows", 20)))
    except (TypeError, ValueError):
        merged["db"]["sampling"] = {"max_tables": 50, "max_rows": 20}
    return merged


def export_policy(policy: Dict[str, Any], path: str) -> str:
    policy = validate_policy(policy)
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(policy, fh, ensure_ascii=False, indent=2)
    return os.path.abspath(path)


def apply_to_task(task: Dict[str, Any], policy: Dict[str, Any],
                  tool: str) -> Dict[str, Any]:
    """把策略套用到工具任务参数（不覆盖显式传入的字段）。"""
    policy = validate_policy(policy)
    task = dict(task or {})
    if tool == "db-scan":
        db = policy.get("db") or {}
        task.setdefault("sampling", db.get("sampling") or {})
        if "weak" not in task:
            task["weak"] = bool(db.get("weak"))
        if "concurrency" not in task:
            task["concurrency"] = int(db.get("concurrency", 4))
    elif tool == "api":
        api = policy.get("api") or {}
        task.setdefault("level", api.get("level", "standard"))
        task.setdefault("concurrency", int(api.get("concurrency", 3)))
        task.setdefault("delay", float(api.get("delay", 0.3)))
    elif tool == "pcap":
        pcap = policy.get("pcap") or {}
        task.setdefault("max_packets", int(pcap.get("max_packets", 200000)))
    elif tool == "layerb-scan":
        task.setdefault("ports", policy.get("ports", ""))
        task.setdefault("probe_level", policy.get("probe_level", "standard"))
    task["_policy_name"] = policy.get("name", "")
    return task


def threat_config(policy: Dict[str, Any]) -> Dict[str, Any]:
    return (validate_policy(policy).get("threat") or {}).get("windows") or {}


def disabled_threat_rules(policy: Dict[str, Any]) -> List[str]:
    return list((validate_policy(policy).get("threat") or {})
                .get("disabled_rules") or [])
