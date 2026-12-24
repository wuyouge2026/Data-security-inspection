# -*- coding: utf-8 -*-
"""威胁检测引擎（A：载荷规则 + 窗口行为检测 + ATT&CK 标注）。

来源：检查工具箱 ids_engine/threat_detect 的规则思想，按 DSRA 单机离线约束重写：
    - 纯标准库（re + 滑动窗口），不依赖 scapy/hyperscan
    - 载荷规则 10 类（SQLi/XSS/命令注入/路径遍历/C2/Webshell/反序列化/Log4j/DNS隧道/挖矿）
    - 窗口检测 3 类（端口扫描/DDoS/暴力破解），阈值可由 rules/threat_windows.json 覆盖
    - 每条 finding 带 attack_type / mitre_tactic，供 3-3 监测预警条款取证
"""
import json
import os
import re
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

DEFAULT_WINDOW_CONFIG = {
    "window_seconds": 60,
    "port_scan_distinct_ports": 20,
    "ddos_event_threshold": 100,
    "ddos_source_threshold": 10,
    "brute_force_threshold": 5,
}

AUTH_PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP", 3306: "MySQL",
              5432: "PostgreSQL", 6379: "Redis", 1433: "MSSQL",
              27017: "MongoDB", 1521: "Oracle", 21: "FTP"}

FAIL_MARKERS = (
    "failed password", "access denied", "login failed", "authentication failure",
    "invalid password", "认证失败", "登录失败", "口令错误", "access denied for user",
)

# 载荷规则：id / 名称 / 攻击类型 / ATT&CK 战术 / 严重度 / 正则
PAYLOAD_RULES: List[Dict[str, Any]] = [
    {
        "id": "IDS-SQLI", "name": "SQL 注入", "attack_type": "SQL注入攻击",
        "mitre_tactic": "TA0006", "severity": "high", "item_code": "3-3-1-001",
        "patterns": [r"(?i)union\s+(?:all\s+)?select", r"(?i)'\s*or\s*'?1'?\s*=\s*'?1",
                     r"(?i)\bsleep\s*\(\s*\d+\s*\)", r"(?i)\bbenchmark\s*\(",
                     r"(?i)\bdrop\s+table\b", r"(?i)\binformation_schema\."],
    },
    {
        "id": "IDS-XSS", "name": "XSS 注入", "attack_type": "XSS攻击",
        "mitre_tactic": "TA0006", "severity": "medium", "item_code": "3-3-1-001",
        "patterns": [r"(?i)<script[^>]*>", r"(?i)onerror\s*=", r"(?i)javascript:",
                     r"(?i)<img[^>]+src\s*=\s*['\"]?javascript:", r"(?i)document\.cookie"],
    },
    {
        "id": "IDS-CMDI", "name": "命令注入", "attack_type": "命令注入",
        "mitre_tactic": "TA0002", "severity": "high", "item_code": "3-3-1-001",
        "patterns": [r"(?i)(?:;|\||&&|\|\|)\s*(?:id|whoami|uname\s+-a|cat\s+/etc/passwd)\b",
                     r"(?i)(?:;|\|)\s*(?:wget|curl)\s+https?://",
                     r"(?i)(?:;|\|)\s*(?:bash|sh|powershell)\s+-[ci]",
                     r"(?i)/bin/(?:ba|z)?sh\s+-[ci]"],
    },
    {
        "id": "IDS-TRAVERSAL", "name": "路径遍历", "attack_type": "路径遍历",
        "mitre_tactic": "TA0004", "severity": "high", "item_code": "3-3-1-001",
        "patterns": [r"(?:\.\./){2,}", r"(?:\.\.\\){2,}", r"(?i)/etc/passwd\b",
                     r"(?i)\bwin\.ini\b", r"(?i)%2e%2e%2f"],
    },
    {
        "id": "IDS-C2", "name": "疑似 C2/后门通信", "attack_type": "C2通信",
        "mitre_tactic": "TA0011", "severity": "medium", "item_code": "3-3-1-001",
        "patterns": [r"(?i)/(?:gate|beacon|panel|bot|task)\.(?:php|jsp|aspx?)\b",
                     r"(?i)User-Agent:\s*(?:curl|wget|python-requests)/[\d.]+",
                     r"(?i)\bcmd=(?:whoami|systeminfo|ipconfig)\b"],
    },
    {
        "id": "IDS-WEBSHELL", "name": "Webshell 特征", "attack_type": "Webshell上传",
        "mitre_tactic": "TA0002", "severity": "high", "item_code": "3-3-1-001",
        "patterns": [r"(?i)eval\s*\(\s*\$_(?:POST|GET|REQUEST)",
                     r"(?i)assert\s*\(\s*\$_(?:POST|GET)",
                     r"(?i)Runtime\.getRuntime\s*\(\s*\)\.exec",
                     r"(?i)ProcessBuilder\s*\(",
                     r"(?i)\bcmd\.exe\s*/c\b"],
    },
    {
        "id": "IDS-DESER", "name": "反序列化攻击", "attack_type": "反序列化攻击",
        "mitre_tactic": "TA0002", "severity": "high", "item_code": "3-3-1-001",
        "patterns": [r"(?i)java\.io\.ObjectInputStream", r"(?i)readObject\s*\(",
                     r"(?i)CommonsCollections\d?", r"(?i)ysoserial",
                     r"(?i)\xac\xed\x00\x05"],
    },
    {
        "id": "IDS-LOG4J", "name": "Log4j 攻击", "attack_type": "Log4j攻击",
        "mitre_tactic": "TA0002", "severity": "critical", "item_code": "3-3-1-001",
        "patterns": [r"(?i)\$\{jndi:(?:ldap|rmi|dns|http)s?://",
                     r"(?i)\$\{[^}]{0,40}jndi"],
    },
    {
        "id": "IDS-DNSTUNNEL", "name": "DNS 隧道", "attack_type": "DNS隧道",
        "mitre_tactic": "TA0011", "severity": "medium", "item_code": "3-3-1-001",
        "patterns": [r"(?i)(?:[a-z2-7]{30,}\.){2,}[a-z]{2,}",
                     r"(?i)\b[a-f0-9]{40,}\.(?:com|net|org|cn)\b"],
    },
    {
        "id": "IDS-MINER", "name": "挖矿木马", "attack_type": "挖矿木马",
        "mitre_tactic": "TA0040", "severity": "high", "item_code": "3-3-1-001",
        "patterns": [r"(?i)stratum\+(?:tcp|ssl)://", r"(?i)\bxmrig\b",
                     r"(?i)\bminerd\b", r"(?i)coinhive", r"(?i)nicehash",
                     r"(?i)moneroocean"],
    },
]


def _compile_rules(rules: Optional[Iterable[Dict[str, Any]]] = None):
    compiled = []
    for rule in (rules if rules is not None else PAYLOAD_RULES):
        try:
            compiled.append((rule, [re.compile(p) for p in rule["patterns"]]))
        except re.error:
            continue
    return compiled


COMPILED = _compile_rules()


def load_window_config(rules_dir: str = None) -> Dict[str, Any]:
    cfg = dict(DEFAULT_WINDOW_CONFIG)
    base = rules_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
    path = os.path.join(base, "threat_windows.json")
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                for key in cfg:
                    if isinstance(data.get(key), (int, float)):
                        cfg[key] = int(data[key])
        except (OSError, ValueError):
            pass
    return cfg


def _finding(rule: Dict[str, Any], target: str, summary: str,
             samples: List[str] = None, severity: str = None) -> Dict[str, Any]:
    return {
        "rule_id": rule["id"],
        "category": "威胁检测",
        "item_code": rule.get("item_code", "3-3-1-001"),
        "severity": severity or rule.get("severity", "medium"),
        "verdict": "partial",
        "title": f"检测到{rule['name']}特征",
        "target_text": target,
        "evidence_summary": f"{summary}（ATT&CK {rule.get('mitre_tactic', '-')}）",
        "attack_type": rule.get("attack_type", ""),
        "mitre_tactic": rule.get("mitre_tactic", ""),
        "samples": samples or [],
    }


def scan_payload(text: str, exclude_ids: Iterable[str] = None) -> List[Dict[str, Any]]:
    """对文本载荷做规则匹配，返回 findings（同规则只报一次）。"""
    if not text:
        return []
    exclude = set(exclude_ids or [])
    findings = []
    for rule, patterns in COMPILED:
        if rule["id"] in exclude:
            continue
        for rx in patterns:
            m = rx.search(text)
            if m:
                findings.append(_finding(
                    rule, "", f"载荷命中规则「{rule['name']}」（片段 {m.group(0)[:40]!r}）",
                    [text[max(0, m.start() - 20):m.start() + 60]]))
                break
    return findings


def _ts(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return datetime.fromisoformat(str(value)).timestamp()
    except (ValueError, TypeError):
        return 0.0


def _get(event: Any, *keys, default=""):
    if isinstance(event, dict):
        for k in keys:
            if k in event and event[k] not in (None, ""):
                return event[k]
        return default
    for k in keys:
        v = getattr(event, k, None)
        if v not in (None, ""):
            return v
    return default


def normalize_events(events: Iterable[Any]) -> List[Dict[str, Any]]:
    out = []
    for e in events or []:
        try:
            out.append({
                "ts": _ts(_get(e, "ts", "timestamp", "time")),
                "src_ip": str(_get(e, "src_ip", "src", "source")),
                "dst_ip": str(_get(e, "dst_ip", "dst", "destination")),
                "dst_port": int(_get(e, "dst_port", "dport", "port", default=0) or 0),
                "proto": str(_get(e, "proto", "protocol")).upper(),
                "payload": str(_get(e, "payload", "payload_text", "text")),
                "status": str(_get(e, "status")),
            })
        except (ValueError, TypeError):
            continue
    return out


def scan_windows(events: Iterable[Any], config: Dict[str, Any] = None,
                 cancel_check=None) -> List[Dict[str, Any]]:
    """窗口行为检测：端口扫描 / DDoS / 暴力破解。"""
    cfg = dict(DEFAULT_WINDOW_CONFIG)
    cfg.update(config or {})
    window = float(cfg["window_seconds"])
    events = normalize_events(events)
    if not events:
        return []
    events.sort(key=lambda e: e["ts"] or 0.0)

    findings: List[Dict[str, Any]] = []
    # 1) 端口扫描：单源在窗口内访问不同目的端口数超阈值
    by_src = defaultdict(list)
    for e in events:
        by_src[e["src_ip"]].append(e)
    for src, items in by_src.items():
        if cancel_check and cancel_check():
            break
        ports = {e["dst_port"] for e in items if e["dst_port"]}
        if len(ports) < int(cfg["port_scan_distinct_ports"]):
            continue
        timestamps = sorted(e["ts"] for e in items if e["ts"]) or [0.0]
        span = timestamps[-1] - timestamps[0]
        if span and span > window * 10:
            continue
        rule = {"id": "IDS-WIN-PORTSCAN", "name": "端口扫描行为",
                "attack_type": "端口扫描", "mitre_tactic": "TA0043",
                "severity": "medium", "item_code": "3-3-1-001"}
        findings.append(_finding(
            rule, src,
            f"{src} 在约 {int(span)}s 内访问 {len(ports)} 个不同端口"
            f"（阈值 {cfg['port_scan_distinct_ports']}）"))

    # 2) DDoS：单目的在窗口内事件数/源数超阈值
    by_dst = defaultdict(list)
    for e in events:
        by_dst[e["dst_ip"]].append(e)
    for dst, items in by_dst.items():
        if cancel_check and cancel_check():
            break
        if len(items) < int(cfg["ddos_event_threshold"]):
            continue
        sources = {e["src_ip"] for e in items}
        if len(sources) < int(cfg["ddos_source_threshold"]):
            continue
        rule = {"id": "IDS-WIN-DDOS", "name": "DDoS/流量洪泛",
                "attack_type": "DDoS", "mitre_tactic": "TA0040",
                "severity": "high", "item_code": "3-3-1-001"}
        findings.append(_finding(
            rule, dst,
            f"{dst} 在 {int(window)}s 窗口内收到 {len(items)} 个事件、"
            f"{len(sources)} 个来源（阈值 {cfg['ddos_event_threshold']}/"
            f"{cfg['ddos_source_threshold']}）"))

    # 3) 暴力破解：认证端口高频失败
    brute = defaultdict(int)
    for e in events:
        if e["dst_port"] not in AUTH_PORTS:
            continue
        text = (e["payload"] or "").lower()
        if any(marker in text for marker in FAIL_MARKERS) or e["status"] in ("401", "403"):
            brute[(e["src_ip"], e["dst_ip"], e["dst_port"])] += 1
    for (src, dst, port), count in brute.items():
        if count < int(cfg["brute_force_threshold"]):
            continue
        rule = {"id": "IDS-WIN-BRUTE", "name": "暴力破解",
                "attack_type": "暴力破解", "mitre_tactic": "TA0006",
                "severity": "high", "item_code": "3-3-1-001"}
        findings.append(_finding(
            rule, f"{src} -> {dst}:{port}",
            f"{AUTH_PORTS[port]} 认证失败 {count} 次（阈值 "
            f"{cfg['brute_force_threshold']}），疑似暴力破解"))
    return findings


def analyze(events: Iterable[Any], payload_texts: Iterable[str] = None,
            config: Dict[str, Any] = None,
            cancel_check=None) -> Dict[str, Any]:
    """组合分析：窗口检测 + 载荷规则，返回 {findings, by_type, summary}。"""
    findings = list(scan_windows(events, config, cancel_check))
    for text in payload_texts or []:
        if cancel_check and cancel_check():
            break
        findings.extend(scan_payload(text))
    by_type = defaultdict(int)
    for f in findings:
        by_type[f.get("attack_type") or "其他"] += 1
    return {
        "findings": findings,
        "by_type": dict(by_type),
        "summary": f"威胁检测：{len(findings)} 条（" + "、".join(
            f"{k} {v}" for k, v in by_type.items()) + "）" if findings else "威胁检测：未发现",
    }
