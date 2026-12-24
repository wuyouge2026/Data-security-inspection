# -*- coding: utf-8 -*-
"""pcap / pcapng 离线解析与核查（N14 / P1-4 增强）。

能力：
    - 流式读取（不一次性载入内存），支持 pcap（LE/BE、微秒/纳秒）与 pcapng
    - 链路类型：Ethernet / Raw IP / Null / Linux SLL
    - TCP 流重组：按四元组缓存载荷，拼接跨包 HTTP 请求后统一检测
    - 检测：HTTP 明文（URL 解码后 SQLi/XSS 特征）、敏感数据规则、
      明文应用协议、TLS 记录、外部目标（供出境联动）
"""
import ipaddress
import re
import struct

import threat_engine as threat_mod
import urllib.parse
from typing import Any, Dict, Iterator, List, Optional

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 4),
    b"\xa1\xb2\xc3\xd4": (">", 4),
    b"\x4d\x3c\xb2\xa1": ("<", 4),
    b"\xa1\xb2\x3c\x4d": (">", 4),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
                b"OPTIONS ", b"PATCH ")
HTTP_REQ_RE = re.compile(
    rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) HTTP/1\.[01]\r?\n(.*?)\r?\n\r?\n",
    re.DOTALL)
PLAINTEXT_PORTS = {21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3",
                   143: "IMAP", 389: "LDAP", 3306: "MySQL(未加密)", 6379: "Redis"}
_SQLI_SIG = re.compile(rb"(?i)(union\s+select|'\s*or\s*'1'='1|sleep\(\d+\)|benchmark\()")
_XSS_SIG = re.compile(rb"(?i)<script[^>]*>|onerror\s*=|javascript:")
MAX_FLOW_BUFFER = 512 * 1024


# ============================================================
# 读取：pcap / pcapng 流式迭代
# ============================================================
def iter_packets(path: str, max_packets: int = 200000) -> Iterator[Dict[str, Any]]:
    """流式产出报文 {ts, caplen, origlen, data}（pcap / pcapng 自适应）。"""
    with open(path, "rb") as fh:
        magic = fh.read(4)
        if magic == PCAPNG_MAGIC:
            yield from _iter_pcapng(fh, max_packets, pending_type=PCAPNG_MAGIC)
            return
        if magic not in PCAP_MAGICS:
            raise ValueError("不是有效的 pcap/pcapng 文件（魔数不匹配）")
        endian, _ = PCAP_MAGICS[magic]
        head = fh.read(20)
        if len(head) < 20:
            return
        _, _, _, _, _, linktype = struct.unpack(endian + "HHiiii", head)
        count = 0
        while count < max_packets:
            rec = fh.read(16)
            if len(rec) < 16:
                return
            ts_sec, ts_usec, caplen, origlen = struct.unpack(endian + "IIII", rec)
            data = fh.read(caplen)
            if len(data) < caplen:
                return
            yield {"ts": ts_sec + ts_usec / 1_000_000.0, "caplen": caplen,
                   "origlen": origlen, "data": data, "linktype": linktype}
            count += 1


def _iter_pcapng(fh, max_packets: int,
                 pending_type: int = None) -> Iterator[Dict[str, Any]]:
    """解析 pcapng（SHB/IDB/EPB/SPB），自动判定字节序。"""
    KNOWN_TYPES = {0x0A0D0D0A, 1, 2, 3, 6}
    endian = "<"
    linktype = LINKTYPE_ETHERNET
    count = 0
    block_type = pending_type
    while count < max_packets:
        if block_type is None:
            raw_t = fh.read(4)
            if len(raw_t) < 4:
                return
            lt = int.from_bytes(raw_t, "little")
            bt = int.from_bytes(raw_t, "big")
            if lt in KNOWN_TYPES:
                block_type, endian = lt, "<"
            elif bt in KNOWN_TYPES:
                block_type, endian = bt, ">"
            else:
                return
        raw_len = fh.read(4)
        if len(raw_len) < 4:
            return
        block_len = int.from_bytes(raw_len, "little" if endian == "<" else "big")
        if block_len < 12 or block_len > 64 * 1024 * 1024:
            return
        body = fh.read(block_len - 8)
        if len(body) < 8:
            return
        body = body[:-4]
        if block_type == 0x0A0D0D0A:
            bom = body[:4]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
        elif block_type == 1:  # IDB
            if len(body) >= 8:
                linktype = int.from_bytes(body[:2], "little" if endian == "<" else "big")
        elif block_type == 6:  # EPB
            if len(body) >= 20:
                iface = int.from_bytes(body[0:4], "little" if endian == "<" else "big")
                ts_high = int.from_bytes(body[4:8], "little" if endian == "<" else "big")
                ts_low = int.from_bytes(body[8:12], "little" if endian == "<" else "big")
                caplen = int.from_bytes(body[12:16], "little" if endian == "<" else "big")
                origlen = int.from_bytes(body[16:20], "little" if endian == "<" else "big")
                data = body[20:20 + caplen]
                yield {"ts": ((ts_high << 32) | ts_low) / 1_000_000.0,
                       "caplen": caplen, "origlen": origlen,
                       "data": data, "linktype": linktype}
                count += 1
        elif block_type == 3:  # SPB
            if len(body) >= 4:
                origlen = int.from_bytes(body[:4], "little" if endian == "<" else "big")
                data = body[4:4 + origlen]
                yield {"ts": 0.0, "caplen": len(data), "origlen": origlen,
                       "data": data, "linktype": linktype}
                count += 1
        block_type = None


def parse_pcap(path: str) -> Dict[str, Any]:
    """兼容旧接口：全量解析（小文件/测试用）。"""
    packets = []
    linktype = LINKTYPE_ETHERNET
    for pkt in iter_packets(path, max_packets=1_000_000):
        linktype = pkt.pop("linktype", LINKTYPE_ETHERNET)
        packets.append(pkt)
    return {"packets": packets, "linktype": linktype, "truncated": False}


# ============================================================
# 二层/三层解析
# ============================================================
def _l3_offset(linktype: int, data: bytes) -> Optional[int]:
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None
        if data[12:14] == b"\x81\x00":
            return 18 if len(data) >= 18 else None
        return 14
    if linktype in (LINKTYPE_RAW,):
        return 0
    if linktype == LINKTYPE_NULL:
        return 4
    if linktype == LINKTYPE_LINUX_SLL:
        return 16
    return None


def _parse_ipv4(pkt: bytes, off: int) -> Optional[Dict[str, Any]]:
    if len(pkt) < off + 20 or (pkt[off] >> 4) != 4:
        return None
    ihl = (pkt[off] & 0x0F) * 4
    proto = pkt[off + 9]
    total_len = struct.unpack("!H", pkt[off + 2:off + 4])[0]
    src = ".".join(str(b) for b in pkt[off + 12:off + 16])
    dst = ".".join(str(b) for b in pkt[off + 16:off + 20])
    l4_off = off + ihl
    l4 = pkt[l4_off:l4_off + max(total_len - ihl, 0)] if total_len else pkt[l4_off:]
    return {"src": src, "dst": dst, "proto": proto, "l4": l4}


def _parse_ipv6(pkt: bytes, off: int) -> Optional[Dict[str, Any]]:
    if len(pkt) < off + 40 or (pkt[off] >> 4) != 6:
        return None
    next_hdr = pkt[off + 6]
    try:
        src = str(ipaddress.IPv6Address(pkt[off + 8:off + 24]))
        dst = str(ipaddress.IPv6Address(pkt[off + 24:off + 40]))
    except ValueError:
        return None
    return {"src": src, "dst": dst, "proto": next_hdr, "l4": pkt[off + 40:]}


def parse_packet(pkt: Dict[str, Any], linktype: int) -> Optional[Dict[str, Any]]:
    data = pkt["data"]
    off = _l3_offset(linktype, data)
    if off is None or len(data) <= off:
        return None
    info = _parse_ipv4(data, off) or _parse_ipv6(data, off)
    if info is None:
        return None
    l4 = info["l4"]
    sport = dport = 0
    payload = b""
    if info["proto"] == 6 and len(l4) >= 20:
        sport, dport = struct.unpack("!HH", l4[:4])
        data_off = (l4[12] >> 4) * 4
        payload = l4[data_off:] if len(l4) > data_off else b""
    elif info["proto"] == 17 and len(l4) >= 8:
        sport, dport = struct.unpack("!HH", l4[:4])
        payload = l4[8:]
    return {"ts": pkt.get("ts", 0.0), "src": info["src"], "dst": info["dst"],
            "proto": info["proto"], "sport": sport, "dport": dport,
            "payload": payload, "caplen": pkt.get("caplen", len(data))}


# ============================================================
# TCP 流重组（P1-4）
# ============================================================
class TcpFlowAssembler:
    """按四元组缓存 TCP 载荷，重组完整 HTTP 请求（仅评估用途，容忍乱序缺失）。"""

    def __init__(self, max_buffer: int = MAX_FLOW_BUFFER):
        self.max_buffer = max_buffer
        self._flows: Dict[tuple, Dict[str, Any]] = {}

    def feed(self, flow: tuple, payload: bytes) -> List[Dict[str, Any]]:
        """追加载荷，返回本次重组出的完整 HTTP 请求事件列表。"""
        if not payload:
            return []
        state = self._flows.setdefault(flow, {"buf": b"", "parsed": 0})
        state["buf"] += payload
        if len(state["buf"]) > self.max_buffer:
            state["buf"] = state["buf"][-self.max_buffer:]
            state["parsed"] = max(0, state["parsed"] - (len(state["buf"]) - self.max_buffer))
        events = []
        buf = state["buf"]
        search_from = state["parsed"]
        while True:
            idx = buf.find(b"\r\n\r\n", search_from)
            if idx < 0:
                break
            head_start = self._find_request_start(buf, idx)
            if head_start is None:
                break
            block = buf[head_start:idx + 4]
            m = HTTP_REQ_RE.match(block)
            if m:
                headers = m.group(3).decode("latin-1", errors="replace")
                host = ""
                for line in headers.splitlines():
                    if line.lower().startswith("host:"):
                        host = line.split(":", 1)[1].strip()
                        break
                events.append({
                    "method": m.group(1).decode(),
                    "uri": m.group(2).decode(errors="replace"),
                    "host": host,
                    "raw_text": block.decode("latin-1", errors="replace"),
                })
            state["parsed"] = idx + 4
            search_from = state["parsed"]
        return events

    @staticmethod
    def _find_request_start(buf: bytes, header_end: int) -> Optional[int]:
        start = buf.rfind(b"\r\n\r\n", 0, header_end - 3)
        start = 0 if start < 0 else start + 4
        for method in HTTP_METHODS:
            pos = buf.find(method, start)
            if pos >= 0 and pos < header_end:
                return pos
        return None


# 兼容旧名（单包解析路径）
def _http_request(payload: bytes) -> Optional[Dict[str, Any]]:
    m = HTTP_REQ_RE.match(payload[:8192])
    if not m:
        return None
    headers = m.group(3).decode("latin-1", errors="replace")
    host = ""
    for line in headers.splitlines():
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    return {"method": m.group(1).decode(), "uri": m.group(2).decode(errors="replace"),
            "host": host}


# ============================================================
# 分析主流程
# ============================================================
def analyze_pcap(path: str, patterns: List[Dict[str, Any]] = None,
                 rules_dir: str = None, max_packets: int = 200000,
                 cancel_check=None, reassembly: bool = True,
                 threat_config: Dict[str, Any] = None,
                 disabled_threat_rules: List[str] = None) -> Dict[str, Any]:
    """离线抓包分析：协议分布 / HTTP / 流重组 / 载荷检测 / 明文协议。"""
    findings: List[Dict[str, Any]] = []
    http_count = tls_count = 0
    plaintext: Dict[str, int] = {}
    talkers: Dict[str, int] = {}
    dst_ips: Dict[str, int] = {}
    sensitive_hits: Dict[str, Dict[str, Any]] = {}
    seen_findings = set()
    scanners = []
    if patterns:
        try:
            from sensitive_scanner import _PatternScanner
            scanners = [_PatternScanner(p) for p in patterns]
        except Exception:
            scanners = []
    assembler = TcpFlowAssembler() if reassembly else None
    packets = 0
    truncated = False

    def _emit(rule_id, title, summary, target, sev, item, samples, category):
        key = (rule_id, target)
        if key in seen_findings:
            return
        seen_findings.add(key)
        findings.append({"rule_id": rule_id, "category": category,
                         "item_code": item, "severity": sev, "verdict": "partial",
                         "title": title, "target_text": target,
                         "evidence_summary": summary, "samples": samples})

    def _scan_text(text: str, target: str, src: str):
        try:
            decoded = urllib.parse.unquote(text)
        except Exception:
            decoded = text
        raw = decoded.encode("latin-1", errors="replace")
        if _SQLI_SIG.search(raw):
            _emit("PCAP-HTTP-SQLI", "抓包发现疑似 SQL 注入请求",
                  f"请求载荷命中 SQL 注入特征：{text[:160]}；须结合日志人工复核。",
                  target, "high", "2-4-2-001", [text[:200]], "传输安全")
        if _XSS_SIG.search(raw):
            _emit("PCAP-HTTP-XSS", "抓包发现疑似 XSS 载荷",
                  "HTTP 请求载荷命中脚本注入特征，须人工复核。",
                  target, "medium", "2-4-2-001", [text[:200]], "传输安全")
        # A：威胁规则（命令注入/遍历/C2/Webshell/反序列化/Log4j/DNS隧道/挖矿）
        try:
            _exclude = ("IDS-SQLI", "IDS-XSS") + tuple(disabled_threat_rules or ())
            for tf in threat_mod.scan_payload(decoded, exclude_ids=_exclude):
                _emit("PCAP-" + tf["rule_id"], tf["title"],
                      tf["evidence_summary"], target, tf["severity"],
                      tf["item_code"], tf["samples"], "威胁检测")
        except Exception:
            pass
        for sc in scanners:
            before = sc.hits
            try:
                sc.feed(decoded, 0)
            except Exception:
                continue
            if sc.hits > before:
                rid = sc.spec.get("id", "")
                entry = sensitive_hits.setdefault(rid, {
                    "rule_id": f"PCAP-{rid}", "category": "数据防泄露",
                    "item_code": sc.spec.get("item_code", "3-5-1-002"),
                    "severity": sc.spec.get("severity", "medium"),
                    "verdict": "partial",
                    "title": f"传输流量中明文传输{sc.spec.get('name', '敏感数据')}",
                    "target_text": target,
                    "evidence_summary": (f"HTTP 明文流量命中 {sc.spec.get('name')} "
                                         f"{sc.hits - before} 处（样例已脱敏），"
                                         "违反传输加密要求（2-4 传输 / 3-5 防泄露）。"),
                    "samples": list(sc.samples[-2:]),
                })

    linktype = LINKTYPE_ETHERNET
    events: List[Dict[str, Any]] = []
    for pkt in iter_packets(path, max_packets=max_packets):
        if cancel_check and cancel_check():
            break
        packets += 1
        linktype = pkt.get("linktype", linktype)
        p = parse_packet(pkt, linktype)
        if not p:
            continue
        talkers[p["src"]] = talkers.get(p["src"], 0) + 1
        dst_ips[p["dst"]] = dst_ips.get(p["dst"], 0) + 1
        payload = p["payload"]
        if len(events) < 20000:
            events.append({
                "ts": p.get("ts", 0.0), "src_ip": p["src"], "dst_ip": p["dst"],
                "dst_port": p["dport"], "proto": "TCP" if p["proto"] == 6 else "UDP",
                "payload": payload[:200].decode("latin-1", errors="replace"),
            })
        if payload[:1] == b"\x16":
            tls_count += 1
            continue
        target = f"{p['src']} -> {p['dst']}:{p['dport']}"

        if p["proto"] == 6 and payload:
            if payload[:1] in b"GPHDOd":
                http_count += 1
                _scan_text(payload.decode("latin-1", errors="replace"), target, p["src"])
            if assembler is not None:
                flow = (p["src"], p["sport"], p["dst"], p["dport"])
                for ev in assembler.feed(flow, payload):
                    _scan_text(ev["raw_text"], target, p["src"])
        elif p["proto"] == 6 and p["dport"] in PLAINTEXT_PORTS and payload:
            name = PLAINTEXT_PORTS[p["dport"]]
            plaintext[name] = plaintext.get(name, 0) + 1

    # A：窗口行为检测（端口扫描 / DDoS / 暴力破解）
    _win_cfg = dict(threat_mod.load_window_config(rules_dir))
    if threat_config:
        _win_cfg.update({k: v for k, v in threat_config.items()
                         if isinstance(v, (int, float))})
    for w in threat_mod.scan_windows(events, _win_cfg):
        w = dict(w)
        w["rule_id"] = "PCAP-" + w["rule_id"]
        findings.append(w)

    for name, cnt in plaintext.items():
        _emit("PCAP-PLAINTEXT-PROTO", f"检测到明文应用协议流量：{name}",
              f"抓包中 {name} 明文流量 {cnt} 个报文；建议启用加密通道或限制明文协议使用。",
              name, "medium", "2-4-1-001", [], "传输安全")
    findings.extend(list(sensitive_hits.values()))

    return {
        "packets": packets,
        "truncated": truncated,
        "http_requests": http_count,
        "tls_records": tls_count,
        "plaintext_protocols": [{"name": k, "packets": v} for k, v in plaintext.items()],
        "top_talkers": [{"ip": k, "packets": v} for k, v in
                        sorted(talkers.items(), key=lambda kv: -kv[1])[:10]],
        "dst_ips": [{"ip": k, "packets": v} for k, v in
                    sorted(dst_ips.items(), key=lambda kv: -kv[1])[:20]],
        "findings": findings,
        "summary": (f"报文 {packets} 个；HTTP 请求 {http_count} 个；"
                    f"TLS 记录 {tls_count} 个；明文协议 {sum(plaintext.values())} 个；"
                    f"发现 {len(findings)} 条草稿问题"),
    }


def analyze_paths(paths: List[str], patterns: List[Dict[str, Any]] = None,
                  max_packets: int = 200000, cancel_check=None,
                  threat_config: Dict[str, Any] = None,
                  disabled_threat_rules: List[str] = None) -> Dict[str, Any]:
    """批量分析多个 pcap 文件（P0-3 输入适配：多文件/目录）。"""
    merged = {"packets": 0, "http_requests": 0, "tls_records": 0,
              "plaintext_protocols": [], "top_talkers": [], "dst_ips": [],
              "findings": [], "files": []}
    seen = set()
    plain_accum: Dict[str, int] = {}
    for path in paths:
        if cancel_check and cancel_check():
            break
        try:
            r = analyze_pcap(path, patterns=patterns, max_packets=max_packets,
                             cancel_check=cancel_check,
                             threat_config=threat_config,
                             disabled_threat_rules=disabled_threat_rules)
        except Exception as e:
            merged["files"].append({"path": path, "error": str(e)})
            continue
        merged["files"].append({"path": path, "packets": r["packets"],
                                "findings": len(r["findings"])})
        merged["packets"] += r["packets"]
        merged["http_requests"] += r["http_requests"]
        merged["tls_records"] += r["tls_records"]
        for item in r["plaintext_protocols"]:
            plain_accum[item["name"]] = plain_accum.get(item["name"], 0) + item["packets"]
        for f in r["findings"]:
            key = (f["rule_id"], f.get("target_text", ""))
            if key in seen:
                continue
            seen.add(key)
            merged["findings"].append(f)
    merged["plaintext_protocols"] = [{"name": k, "packets": v}
                                     for k, v in plain_accum.items()]
    merged["summary"] = (f"共 {len(merged['files'])} 个抓包文件、{merged['packets']} 个报文；"
                         f"发现 {len(merged['findings'])} 条草稿问题")
    return merged
