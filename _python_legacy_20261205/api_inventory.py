# -*- coding: utf-8 -*-
"""接口资产画像（B：路径归一化 / 风险标签 / 风险分级）。

来源：检查工具箱 api_inventory_service 的接口识别思路，按 DSRA 数据模型精简：
    - 输入：探测得到的接口清单（"GET /api/user/123?phone=1" 形式）
    - 输出：归一化路径、方法、查询参数、风险标签、风险分值/等级
    - 供 orchestrator 写台账、报告引用与复核排序
"""
import re
from typing import Any, Dict, Iterable, List

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                     r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
NUM_RE = re.compile(r"/\d+(?=/|$)")
HEX_RE = re.compile(r"/(?:[0-9a-fA-F]{16,})(?=/|$)")

SENSITIVE_PARAM_HINTS = (
    "id", "uid", "user", "account", "phone", "mobile", "email", "card",
    "token", "key", "secret", "password", "pwd", "file", "path", "url",
    "callback", "redirect", "next", "sql", "cmd", "query",
)
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
HIGH_SCORE_METHODS = {"DELETE"}
FILE_PARAM_HINTS = ("file", "path", "filename", "upload", "download", "dir")
REDIRECT_HINTS = ("callback", "redirect", "next", "url", "return")


def normalize_path(uri: str) -> str:
    """路径归一化：去查询、UUID/数字段替换为 {id}，压缩重复斜杠。"""
    path = (uri or "").split("?", 1)[0].split("#", 1)[0].strip()
    if not path:
        return "/"
    path = UUID_RE.sub("/{id}", path)
    path = HEX_RE.sub("/{id}", path)
    path = NUM_RE.sub("/{id}", path)
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > 1:
        path = path.rstrip("/")
    return path or "/"


def query_keys(uri: str) -> List[str]:
    q = (uri or "").split("?", 1)[1] if "?" in (uri or "") else ""
    keys = []
    for pair in q.split("&"):
        if not pair:
            continue
        key = pair.split("=", 1)[0].strip()
        if key:
            keys.append(key.lower())
    return keys


def risk_tags(method: str, path: str, keys: Iterable[str],
              unauth: bool = False) -> List[str]:
    tags = []
    keys = [k.lower() for k in keys]
    if unauth:
        tags.append("疑似未鉴权")
    if any(h in "".join(keys) for h in SENSITIVE_PARAM_HINTS) or any(
            h in path.lower() for h in ("/user", "/account", "/member", "/customer")):
        tags.append("敏感数据参数")
    if method in WRITE_METHODS:
        tags.append("写操作")
    if method in HIGH_SCORE_METHODS:
        tags.append("高危方法")
    if "{id}" in path:
        tags.append("疑似越权(IDOR)")
    if any(h in "".join(keys) for h in FILE_PARAM_HINTS) or "file" in path.lower():
        tags.append("文件操作")
    if any(h in "".join(keys) for h in REDIRECT_HINTS):
        tags.append("跳转/回调")
    return tags


def risk_level(tags: List[str], method: str) -> str:
    score = 0
    if "疑似未鉴权" in tags:
        score += 5
    if "写操作" in tags:
        score += 2
    if "高危方法" in tags:
        score += 2
    if "敏感数据参数" in tags:
        score += 2
    if "疑似越权(IDOR)" in tags:
        score += 2
    if "文件操作" in tags:
        score += 1
    if "跳转/回调" in tags:
        score += 1
    if method == "GET" and not tags:
        score += 0
    if score >= 6:
        return "high"
    if score >= 3:
        return "medium"
    return "low"


def enrich_endpoints(endpoints: Iterable[str], unauth: bool = False
                     ) -> List[Dict[str, Any]]:
    """把 "GET /api/x?id=1" 列表转为结构化接口画像。"""
    out = []
    seen = set()
    for ep in endpoints or []:
        raw = str(ep).strip()
        if not raw:
            continue
        if " " in raw:
            method, uri = raw.split(" ", 1)
            method = method.upper()
        else:
            method, uri = "GET", raw
        norm = normalize_path(uri)
        key = (method, norm)
        if key in seen:
            continue
        seen.add(key)
        keys = query_keys(uri)
        tags = risk_tags(method, norm, keys, unauth=unauth)
        out.append({
            "endpoint": raw,
            "method": method,
            "uri": uri,
            "normalized_path": norm,
            "query_keys": keys,
            "risk_tags": tags,
            "risk_level": risk_level(tags, method),
        })
    return out


def build_inventory(host: str, api_info: Dict[str, Any]) -> Dict[str, Any]:
    """按探测结果生成单主机接口台账（含风险分级统计）。"""
    api_info = api_info or {}
    enriched = enrich_endpoints(api_info.get("endpoints") or [],
                                unauth=bool(api_info.get("unauth_sample")))
    counts = {"high": 0, "medium": 0, "low": 0}
    for item in enriched:
        counts[item["risk_level"]] = counts.get(item["risk_level"], 0) + 1
    return {
        "host": host,
        "doc_url": api_info.get("doc_url", ""),
        "endpoints": enriched,
        "counts": counts,
        "unauth_sample": api_info.get("unauth_sample", ""),
        "summary": (f"接口 {len(enriched)} 个（高 {counts['high']}/中 {counts['medium']}/"
                    f"低 {counts['low']}）"),
    }


def summarize_inventory(inventories: Iterable[Dict[str, Any]]) -> str:
    hosts = 0
    total = high = 0
    for inv in inventories or []:
        hosts += 1
        total += len(inv.get("endpoints") or [])
        high += (inv.get("counts") or {}).get("high", 0)
    return f"接口台账：{hosts} 个主机、{total} 个接口（高风险 {high}）"
