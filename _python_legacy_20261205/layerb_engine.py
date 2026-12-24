# -*- coding: utf-8 -*-
"""
层次 B 主动核查引擎（缺失补齐 A1 + 深度演进 D1~D6，纯标准库实现）

能力（对齐 Go engines/layerb/discovery.go 口径）：
    - 目标解析：单 IP / IPv4 CIDR / 混合列表（总量钳制防误扫）
    - TCP 连接扫描：主机存活 + 端口开放（并发 + 可取消）
    - D1 Banner 被动读取：连接后不注入任何数据，仅被动 recv（500ms/512B）
    - D2 服务级握手解析：MySQL 握手版本串 / SSH banner / FTP·SMTP 220 行
    - D3 Redis 未授权检测：PING→+PONG 即无认证（低侵入主动，标准级别启用）
    - D4 Banner 敏感数据检测：banner 文本复用 sensitive_scanner 规则
    - D5 TLS 在线证书检测：443/8443 取证书 → cert_inspector 解析
    - D6 服务版本输出：供调用方做 NVD CVE 联动
    - 白名单抑制：ip / cidr / port 三类规则命中不产出 finding，并计数

安全约束：
    - 侵入性分级：passive（仅被动读）< standard（标准协议握手/PING）< deep（保留扩展）；
      scan(probe_level=...) 控制 Redis 未授权检测 / TLS 证书检测等主动项的启用；
      授权引用号由调用方写入任务表（layerb_scan_tasks.authorization_ref）。
    - 不发送任何攻击载荷，仅标准协议报文与被动读取。
"""

import base64
import ipaddress
import re
import socket
import ssl
import time
from datetime import date, datetime
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

#: 单次扫描主机总数上限（超出直接拒绝，防止误配置扫全网）
MAX_HOSTS = 1024
#: 默认探测端口（常见管理与数据服务）
DEFAULT_PORTS = [21, 22, 23, 25, 80, 135, 443, 445, 1433, 3306, 3389, 6379, 8080, 8443]
#: 连接超时（秒）
CONNECT_TIMEOUT = 0.8
#: D1 Banner 被动读取超时/上限（对齐 Go discovery.go 常量口径）
BANNER_READ_TIMEOUT = 0.5
MAX_BANNER_BYTES = 512
#: 最大并发
MAX_WORKERS = 64
#: TLS 服务端口
TLS_PORTS = (443, 8443)

PORT_SERVICE = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 80: "http",
    135: "rpc", 443: "https", 445: "smb", 1433: "mssql", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 1521: "oracle", 27017: "mongodb",
    6379: "redis", 8080: "http-alt", 8443: "https-alt",
}

#: 主动探测涉及端口（standard 级别启用握手/PING；passive 仅被动读）
ACTIVE_PORTS = (6379, 80, 8080)

PROBE_LEVELS = ("passive", "standard", "deep")

#: 引擎能力清单（F2"引擎规格"展示用；D1~D6 后更新）
LAYERB_ENGINE_SPECS = [
    {
        "name": "TCP 端口探测",
        "version": "1.0",
        "capability": "主机存活识别 + 常见 TCP 端口开放检测",
        "requires_auth": True,
    },
    {
        "name": "Banner 被动读取",
        "version": "1.1",
        "capability": "连接后被动读取服务首包（不注入数据，非破坏性）",
        "requires_auth": False,
    },
    {
        "name": "服务指纹识别",
        "version": "1.1",
        "capability": "MySQL/SSH/FTP/SMTP 握手与 banner 版本解析；Redis PING 探测（标准级）",
        "requires_auth": True,
    },
    {
        "name": "Banner 敏感数据检测",
        "version": "1.1",
        "capability": "banner 文本复用层次 A 敏感数据规则（规则单源）",
        "requires_auth": False,
    },
    {
        "name": "TLS 在线证书检测",
        "version": "1.1",
        "capability": "443/8443 在线取证书：有效期/签名算法/密钥强度（标准级）",
        "requires_auth": True,
    },
    {
        "name": "白名单误报抑制",
        "version": "1.0",
        "capability": "ip/cidr/port 三类规则命中不产出 finding，命中自动计数",
        "requires_auth": False,
    },
]


class ScanAborted(Exception):
    """扫描被取消（协作式取消，整改 R3 口径）"""


def parse_targets(text: str, max_hosts: int = MAX_HOSTS) -> List[str]:
    """解析目标文本 → 去重后的 IP 列表

    支持：单 IP、IPv4 CIDR、逗号/空格/换行分隔混合列表。
    Raises:
        ValueError: 目标为空 / 含非法地址 / 超出主机上限
    """
    if not text or not text.strip():
        raise ValueError("扫描目标为空")
    seen: Set = set()
    hosts: List[str] = []
    for token in text.replace(",", " ").replace("\n", " ").split():
        token = token.strip()
        if not token:
            continue
        if "/" in token:
            try:
                net = ipaddress.ip_network(token, strict=False)
            except ValueError as e:
                raise ValueError(f"非法 CIDR：{token}（{e}）")
            for ip in net.hosts():
                if ip not in seen:
                    seen.add(ip)
                    hosts.append(str(ip))
        else:
            try:
                ip = ipaddress.ip_address(token)
            except ValueError as e:
                raise ValueError(f"非法 IP 地址：{token}（{e}）")
            if ip not in seen:
                seen.add(ip)
                hosts.append(str(ip))
        if len(hosts) > max_hosts:
            raise ValueError(f"目标主机数超过上限 {max_hosts}，请缩小扫描范围")
    if not hosts:
        raise ValueError("未解析出有效目标")
    return hosts


def parse_ports(text: str) -> List[int]:
    """解析端口文本（逗号/空格分隔，1-65535）"""
    if not text or not text.strip():
        return list(DEFAULT_PORTS)
    ports: Set = set()
    for token in text.replace(",", " ").split():
        token = token.strip()
        if not token:
            continue
        try:
            p = int(token)
        except ValueError as e:
            raise ValueError(f"非法端口：{token}（{e}）")
        if not (1 <= p <= 65535):
            raise ValueError(f"端口超出范围：{p}")
        ports.add(p)
    if not ports:
        return list(DEFAULT_PORTS)
    return sorted(ports)


class _Whitelist:
    """白名单匹配器：ip / cidr / port / url / regex 五类规则（N7 扩展）"""

    @staticmethod
    def rule_active(rule: Dict[str, Any]) -> bool:
        """启用开关 + 生效/失效时间（日期或 ISO 时间，非法值视为生效）。"""
        enabled = rule.get("enabled", 1)
        if enabled is None:
            enabled = 1
        if enabled in (0, "0", False, "false", "False"):
            return False
        from datetime import datetime as _dt

        def _parse(value):
            text = str(value or "").strip()
            if not text:
                return None
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
                try:
                    return _dt.strptime(text[:len(text)], fmt)
                except ValueError:
                    continue
            return None

        now = _dt.now()
        start = _parse(rule.get("effective_from"))
        end = _parse(rule.get("effective_to"))
        if start and now < start:
            return False
        if end:
            if end.hour == 0 and end.minute == 0 and end.second == 0:
                end = end.replace(hour=23, minute=59, second=59)
            if now > end:
                return False
        return True

    def __init__(self, rules: List[Dict[str, Any]]):
        self._ip: Dict[str, Optional[int]] = {}
        self._cidrs: List = []
        self._ports: Dict[int, Optional[int]] = {}
        self._urls: List = []
        self._regexes: List = []
        self.hit_rule_ids: List[int] = []
        for r in rules or []:
            rid = r.get("id")
            rtype = r.get("rule_type")
            pattern = (r.get("pattern") or "").strip()
            if not pattern:
                continue
            if not self.rule_active(r):
                continue
            try:
                if rtype == "ip":
                    ipaddress.ip_address(pattern)
                    self._ip[pattern] = rid
                elif rtype == "cidr":
                    self._cidrs.append((rid, ipaddress.ip_network(pattern, strict=False)))
                elif rtype == "port":
                    self._ports[int(pattern)] = rid
                elif rtype == "url":
                    self._urls.append((rid, pattern.lower()))
                elif rtype == "regex":
                    self._regexes.append((rid, re.compile(pattern, re.I)))
            except (ValueError, TypeError, re.error):
                continue  # 非法规则跳过

    def host_suppressed(self, ip: str) -> bool:
        if ip in self._ip:
            rid = self._ip[ip]
            if rid:
                self.hit_rule_ids.append(rid)
            return True
        addr = ipaddress.ip_address(ip)
        for rid, net in self._cidrs:
            if addr in net:
                if rid:
                    self.hit_rule_ids.append(rid)
                return True
        return False

    def port_suppressed(self, port: int) -> bool:
        if port in self._ports:
            rid = self._ports[port]
            if rid:
                self.hit_rule_ids.append(rid)
            return True
        return False

    def text_suppressed(self, text: str) -> bool:
        """url / regex 规则：对 finding 的 target_text / title 做文本级抑制。"""
        low = (text or "").lower()
        for rid, prefix in self._urls:
            if prefix and low.startswith(prefix):
                if rid:
                    self.hit_rule_ids.append(rid)
                return True
        for rid, rx in self._regexes:
            if rx.search(text or ""):
                if rid:
                    self.hit_rule_ids.append(rid)
                return True
        return False


# ------------------------------------------------------------------
# D1/D2：被动读取与服务识别
# ------------------------------------------------------------------

_MYSQL_VERSION_RE = re.compile(rb"\x0a([\x20-\x7e]+?)\x00")
_SSH_VERSION_RE = re.compile(rb"SSH-[\d.]+-(\S+)")
_NUM_220_RE = re.compile(rb"^220[ -](\S+)")


def _passive_read(sock: socket.socket, deadline: float = BANNER_READ_TIMEOUT,
                  max_bytes: int = MAX_BANNER_BYTES) -> bytes:
    """D1：被动读取服务首包（不发送任何数据，非破坏性；对齐 Go 口径）"""
    try:
        sock.settimeout(deadline)
        return sock.recv(max_bytes)
    except (socket.timeout, TimeoutError, OSError):
        return b""


_MYSQL_HANDSHAKE_RE = re.compile(rb"(?:\A\x0a|\x00\x0a)(\d[\d.]*[A-Za-z0-9._-]*)\x00")


def _parse_service_banner(port: int, banner: bytes,
                          service: str) -> Tuple[str, str]:
    """D2：从 banner/握手包提取 (服务类型, 版本)；无法识别返回端口推断值

    整改（深度演进实施）：MySQL 识别改为内容特征优先（协议首字节 0x0a +
    数字版本串 + \0 的握手结构），不再依赖固定端口——任意端口上的
    MySQL 服务均可识别。"""
    if not banner:
        return service, ""
    if banner.startswith(b"SSH-"):
        m = _SSH_VERSION_RE.search(banner)
        if m:
            return "ssh", m.group(1).decode(errors="replace")
        return "ssh", ""
    # MySQL 握手结构特征：长度头序号字节 \x00 + \x0a + 数字版本串 + \x00（内容识别，端口无关）
    m = _MYSQL_HANDSHAKE_RE.search(banner)
    if m:
        return "mysql", m.group(1).decode(errors="replace")
    if port == 3306:
        m = _MYSQL_VERSION_RE.search(banner)
        if m:
            return "mysql", m.group(1).decode(errors="replace")
        return "mysql", ""
    if port in (21, 25):
        m = _NUM_220_RE.match(banner)
        if m:
            return service, m.group(1).decode(errors="replace")
        return service, ""
    if port in (80, 8080):
        m = re.search(rb"Server:\s*([^\r\n]+)", banner, re.IGNORECASE)
        if m:
            return "http", m.group(1).decode(errors="replace").strip()
        return "http", ""
    return service, ""


def _redis_unauth_probe(sock: socket.socket, timeout: float = 1.0) -> Optional[Dict[str, Any]]:
    """D3：Redis 未授权访问探测（标准级）：PING→+PONG 即无认证"""
    try:
        sock.settimeout(timeout)
        sock.sendall(b"PING\r\n")
        reply = sock.recv(64)
        if reply.startswith(b"+PONG"):
            return {
                "rule_id": "LB-REDIS-UNAUTH",
                "verdict": "fail",
                "severity": "high",
                "title_suffix": "Redis 未授权访问",
                "evidence_summary": "Redis 服务未启用认证（PING 无需 AUTH 即响应 +PONG），"
                                    "存在未授权数据读取/写入风险；建议启用 requirepass 并绑定内网地址。",
            }
        if b"NOAUTH" in reply or b"ERR" in reply:
            return None  # 已启用认证，不产出 finding
        return None
    except (socket.timeout, TimeoutError, OSError):
        return None


def _tls_cert_probe(ip: str, port: int, timeout: float = 4.0) -> Optional[Dict[str, Any]]:
    """D5：TLS 在线证书检测（标准级）：取证书 → cert_inspector 解析"""
    try:
        pem = ssl.get_server_certificate((ip, port), timeout=timeout)
    except (OSError, ssl.SSLError, ValueError):
        return None
    try:
        from cert_inspector import _parse_certificate_der
        der = base64.b64decode(
            "".join(line for line in pem.splitlines()
                    if "BEGIN" not in line and "END" not in line))
        info = _parse_certificate_der(der)
    except Exception:
        return None

    findings = []
    not_after = info.get("not_after")
    expired = False
    try:
        if isinstance(not_after, datetime):
            expired = not_after.date() < date.today()
        elif isinstance(not_after, date):
            expired = not_after < date.today()
    except Exception:
        pass

    cert_text = f"证书有效期至 {not_after}，签名算法 {info.get('sig_alg', '未知')}"
    if expired:
        findings.append({
            "rule_id": "LB-TLS-CERT-EXPIRED",
            "verdict": "fail",
            "severity": "high",
            "title_suffix": "TLS 证书已过期",
            "evidence_summary": f"端口 {port} 服务证书已过期（{cert_text}）。",
        })
    key_bits = info.get("key_bits")
    try:
        if key_bits and int(key_bits) < 2048:
            findings.append({
                "rule_id": "LB-TLS-KEY-WEAK",
                "verdict": "fail",
                "severity": "medium",
                "title_suffix": "TLS 证书密钥强度不足",
                "evidence_summary": f"证书公钥强度 {key_bits} bits（<2048），存在弱密钥风险。",
            })
    except (TypeError, ValueError):
        pass
    if str(info.get("sig_alg", "")).lower().find("sha1") >= 0:
        findings.append({
            "rule_id": "LB-TLS-SIG-SHA1",
            "verdict": "fail",
            "severity": "medium",
            "title_suffix": "TLS 证书使用 SHA-1 签名",
            "evidence_summary": f"证书签名算法为 SHA-1（{cert_text}），已不安全。",
        })
    if findings:
        # 附加完整证书信息便于人工复核
        findings[-1]["evidence_summary"] += f"；{cert_text}"
    return findings[0] if findings else None


def _tcp_open(ip: str, port: int, timeout: float) -> Optional[socket.socket]:
    """单次 TCP 连接探测：开放返回已连接 socket（供 D1/D2 复用），否则 None"""
    try:
        return socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None


def scan(targets: List[str], ports: List[int], whitelist_rules: List[Dict[str, Any]] = None,
         timeout: float = CONNECT_TIMEOUT, cancel_check: Optional[Callable[[], bool]] = None,
         progress_cb: Optional[Callable[[int, int], None]] = None,
         probe_level: str = "standard") -> Dict[str, Any]:
    """执行层次 B TCP 探测扫描（D1~D6 深度版）

    Args:
        probe_level: passive（仅被动读）/ standard（+握手解析·Redis 探测·TLS 证书）/ deep（保留扩展）

    Returns:
        dict: {
            hosts, findings, suppressed_host, suppressed_port,
            whitelist_rule_ids, duration_ms,
            service_versions: [(product, version, ip, port)],
        }
    """
    if probe_level not in PROBE_LEVELS:
        probe_level = "standard"
    started = time.monotonic()
    wl = _Whitelist(whitelist_rules or [])
    total = len(targets)
    hosts: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    service_versions: List[Tuple[str, str, str, int]] = []
    banners_scanned: List[str] = []
    suppressed_host = 0
    suppressed_port = 0
    done = 0

    for ip in targets:
        if cancel_check is not None and cancel_check():
            raise ScanAborted()
        done += 1
        if progress_cb is not None:
            progress_cb(done, total)
        if wl.host_suppressed(ip):
            suppressed_host += 1
            continue

        open_ports: List[Dict[str, Any]] = []
        for port in ports:
            if wl.port_suppressed(port):
                suppressed_port += 1
                continue
            if cancel_check is not None and cancel_check():
                raise ScanAborted()

            sock = _tcp_open(ip, port, timeout)
            if sock is None:
                continue

            # D1：被动读取首包（不注入数据）
            banner_bytes = _passive_read(sock)
            banner = banner_bytes.decode(errors="replace").strip()
            service, version = _parse_service_banner(port, banner_bytes,
                                                     PORT_SERVICE.get(port, "unknown"))
            active_finding = None

            # D2/D3：标准级启用服务识别与主动探测（标准协议报文/被动 PING）
            if probe_level in ("standard", "deep"):
                if port == 6379 or (not banner_bytes and service == "unknown"):
                    # Redis 探测：固定端口或“静默服务”（无 banner）均尝试 PING（单行、非破坏性）
                    active_finding = _redis_unauth_probe(sock)
                elif service == "http" and not version:
                    # HTTP 服务未带 Server 头时注入一条标准 GET 以获取指纹
                    try:
                        sock.settimeout(timeout + 0.5)
                        sock.sendall(b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n")
                        http_head = sock.recv(1024)
                        m = re.search(rb"Server:\s*([^\r\n]+)", http_head, re.IGNORECASE)
                        if m:
                            version = m.group(1).decode(errors="replace").strip()
                            banner = (banner + "\n" + http_head.decode(errors="replace")).strip()
                    except OSError:
                        pass

            sock.close()

            if banner:
                banners_scanned.append(banner)
            open_ports.append({"port": port, "service": service,
                               "banner": banner[:MAX_BANNER_BYTES],
                               "version": version})
            if version:
                service_versions.append((service, version, ip, port))

            if active_finding:
                findings.append({
                    "source_type": "layerb_scan",
                    "category": "weak_password",
                    "rule_id": active_finding["rule_id"],
                    "item_code": "",
                    "target_text": f"{ip}:{port}",
                    "verdict": active_finding["verdict"],
                    "severity": active_finding["severity"],
                    "title": f"{ip}:{port} {active_finding['title_suffix']}",
                    "evidence_summary": active_finding["evidence_summary"],
                    "samples": "",
                    "asset_payload": "",
                    "host_ip": ip,
                })

        if open_ports:
            hosts.append({"ip": ip, "open_ports": open_ports, "alive": True})
            services_text = "、".join(
                f"{p['port']}({p['service']})" for p in open_ports)
            findings.append({
                "source_type": "layerb_scan",
                "category": "asset",
                "rule_id": "LB-HOST-ALIVE",
                "item_code": "",
                "target_text": ip,
                "verdict": "partial",
                "severity": "low",
                "title": f"发现存活主机 {ip}",
                "evidence_summary": f"TCP 探测发现主机 {ip} 开放端口：{services_text}",
                "samples": "",
                "asset_payload": "",
                "host_ip": ip,
            })
            for p in open_ports:
                risky = p["port"] in (21, 23, 445, 3306, 3389, 6379, 1433)
                findings.append({
                    "source_type": "layerb_scan",
                    "category": "weak_password" if risky else "config_baseline",
                    "rule_id": f"LB-PORT-{p['port']}",
                    "item_code": "",
                    "target_text": f"{ip}:{p['port']}",
                    "verdict": "partial",
                    "severity": "medium" if risky else "low",
                    "title": f"{ip} 开放 {p['port']}({p['service']}) 端口",
                    "evidence_summary": (
                        f"主机 {ip} 对外开放 {p['port']}({p['service']}"
                        + (f"，版本 {p['version']}" if p["version"] else "")
                        + ")；"
                        + ("该端口常见于数据库/远程管理服务，建议核对是否必须对外暴露"
                           if risky else "请结合业务需要核对暴露面")),
                    "samples": "",
                    "asset_payload": "",
                    "host_ip": ip,
                })
        else:
            hosts.append({"ip": ip, "open_ports": [], "alive": False})

    # D4：banner 敏感数据检测（复用层次 A 敏感规则，规则单源）
    if banners_scanned:
        try:
            from sensitive_scanner import load_sensitive_patterns, _PatternScanner
            scanners = [_PatternScanner(p) for p in load_sensitive_patterns()]
            for text in banners_scanned:
                for s in scanners:
                    s.feed(text, 1)
            for s in scanners:
                if s.hits > 0:
                    loc = f"（首处行内）" if s.first_line is not None else ""
                    findings.append({
                        "source_type": "layerb_scan",
                        "category": "sensitive_storage",
                        "rule_id": f"LB-BANNER-{s.spec['id']}",
                        "item_code": s.spec.get("item_code", ""),
                        "target_text": "网络 banner",
                        "verdict": "partial",
                        "severity": "medium",
                        "title": f"服务 banner 检出 {s.spec['name']}",
                        "evidence_summary": (
                            f"banner 命中 {s.hits} 处{loc}；"
                            f"脱敏样例：{'、'.join(s.samples) if s.samples else '-'}"),
                        "samples": "、".join(s.samples),
                        "asset_payload": "",
                        "host_ip": "",
                    })
        except Exception:
            pass  # 敏感检测降级不影响扫描主流程

    return {
        "hosts": hosts,
        "findings": findings,
        "suppressed_host": suppressed_host,
        "suppressed_port": suppressed_port,
        "whitelist_rule_ids": list(dict.fromkeys(wl.hit_rule_ids)),
        "duration_ms": int((time.monotonic() - started) * 1000),
        "service_versions": service_versions,
    }

def filter_findings_by_whitelist(findings, rules):
    """N7：用 url/regex 规则对 finding 列表做文本级抑制。

    Args:
        findings: [{target_text, title, ...}]
        rules: layerb_whitelist 规则行（含 rule_type=url/regex）

    Returns:
        (kept, suppressed_count, hit_rule_ids)
    """
    wl = _Whitelist([r for r in (rules or [])
                     if (r.get("rule_type") in ("url", "regex"))])
    kept = []
    suppressed = 0
    for f in findings or []:
        text = f"{f.get('target_text', '')} {f.get('title', '')}"
        if wl.text_suppressed(text):
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed, list(wl.hit_rule_ids)

# ------------------------------------------------------------------
# P1-2：服务发现 → 工具目标联动
# ------------------------------------------------------------------
DB_PORT_KIND = {3306: "mysql", 5432: "pg", 6379: "redis"}
WEB_PORTS = {80: "http", 8080: "http", 8000: "http", 9000: "http",
             443: "https", 8443: "https"}


def discovery_candidates(findings) -> Dict[str, list]:
    """从层次 B 扫描 findings 生成数据库凭据候选与 Web/接口目标候选。

    Args:
        findings: [{target_text: "ip:port" | "ip", ...}]（evidence_findings/layerb 结果行）

    Returns:
        {"credentials": [{label,kind,host,port,user,password}],
         "urls": [str]}
    """
    credentials, urls = [], []
    seen_hosts = set()
    for f in findings or []:
        target = str(f.get("target_text") or "").strip()
        host, port = target, None
        if ":" in target:
            head, _, tail = target.rpartition(":")
            if tail.isdigit():
                host, port = head, int(tail)
            else:
                host = target
        if not host:
            continue
        kind = DB_PORT_KIND.get(port)
        if kind:
            key = ("db", host, port)
            if key not in seen_hosts:
                seen_hosts.add(key)
                credentials.append({"label": f"{host}:{port}", "kind": kind,
                                    "host": host, "port": port,
                                    "user": "", "password": ""})
        scheme = WEB_PORTS.get(port)
        if scheme:
            key = ("url", host, port)
            if key not in seen_hosts:
                seen_hosts.add(key)
                urls.append(f"{scheme}://{host}:{port}/")
    return {"credentials": credentials, "urls": urls}
