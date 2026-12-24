# -*- coding: utf-8 -*-
"""
Web 安全探测（缺失补齐 A3 + 深度演进 D7~D13，纯标准库实现）

定位：对指定 URL 做安全探测，产出 finding 草稿（待人工复核后进入评估结论）。
仅请求目标 URL 及（deep 级）字典路径与参数级轻量探测，不做爬虫与攻击。

侵入性分级（probe_level）：
    passive  仅响应头基线（安全头/版本泄露/证书校验）
    standard + D7 响应体敏感信息检测 / D8 Cookie 安全属性 / D9 CORS 宽泛配置
             / D13 Server 版本信息（供 CVE 联动）
    deep     + D11 敏感路径字典探测 / D12 参数级注入轻量探测（需最高授权）

安全约束：必须携带书面授权凭证（authorization），由 UI 层强制；
deep 级探测要求授权凭证与 probe_level 双重确认。
"""

import re
import ssl
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional

PROBE_LEVELS = ("passive", "standard", "deep")

#: 安全响应头基线（缺失即产出 finding）
SECURITY_HEADERS = [
    ("X-Content-Type-Options", "缺失防 MIME 嗅探响应头"),
    ("X-Frame-Options", "缺失防点击劫持响应头"),
    ("Content-Security-Policy", "缺失内容安全策略响应头"),
    ("Strict-Transport-Security", "缺失 HSTS 响应头（HTTPS 站点建议启用）"),
]

#: D11 敏感路径字典（可被 rules/probe_paths.json 覆盖）
DEFAULT_PROBE_PATHS = [
    "/.git/config", "/.env", "/backup.zip", "/phpinfo.php",
    "/actuator/env", "/.DS_Store", "/admin/", "/wp-admin/",
]

#: D12 探测参数上限
MAX_INJECT_PARAMS = 5

USER_AGENT = "DSRA-LayerB-WebProbe/1.1"
TIMEOUT = 8.0
BODY_READ_LIMIT = 100 * 1024

#: D12 判定特征
_SQLI_ERROR_RE = re.compile(
    r"(sql syntax|sqlite3?\.|odbc|ORA-\d{5}|MySQLSyntaxErrorException|"
    r"unclosed quotation|You have an error in your SQL)", re.IGNORECASE)
_TRAVERSAL_RE = re.compile(r"root:[x*!]:0:0:")
_XSS_MARKER = "dsraxss12731"


class WebProbeAborted(Exception):
    """探测被取消"""


def normalize_url(url: str) -> str:
    """规范化目标 URL（无 scheme 时默认 http://）"""
    url = (url or "").strip()
    if not url:
        raise ValueError("目标 URL 为空")
    if "://" not in url:
        url = "http://" + url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"非法 URL：{url}")
    return url


def load_probe_paths(rules_dir: str) -> List[str]:
    """D11 路径字典：rules/probe_paths.json 覆盖内置清单"""
    import json
    import os
    paths = list(DEFAULT_PROBE_PATHS)
    path = os.path.join(rules_dir, "probe_paths.json")
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            custom = data.get("paths")
            if isinstance(custom, list) and custom:
                paths = [str(p) for p in custom]
        except Exception:
            pass
    return paths


API_DOC_PATHS = [
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs",
    "/swagger-ui/index.html", "/swagger-ui.html", "/graphql",
]


def probe_api_surface(base: str, ctx, cancel_check=None, headers=None,
                      timeout: float = None) -> tuple:
    """A：数据接口暴露面核查（3-6-1-001/002）。

    探测 OpenAPI/Swagger/GraphQL 文档端点；若文档可公开获取，解析接口清单
    并抽样验证未鉴权访问（仅取 1 个 GET 路径，避免扫描过度）。

    Returns:
        (findings, info)：info={doc_url, endpoint_count, endpoints, unauth_sample}
    """
    import json as _json
    findings: List[Dict[str, Any]] = []
    info = {"doc_url": "", "endpoint_count": 0, "endpoints": [],
            "unauth_sample": ""}
    for path in API_DOC_PATHS:
        if cancel_check is not None and cancel_check():
            raise WebProbeAborted()
        url = base + path
        try:
            status, _h, body, _ = _fetch(url, ctx, cancel_check, headers, timeout)
        except Exception:
            continue
        if status != 200 or not body:
            continue
        text = body.decode(errors="replace")
        low = text[:4000].lower()
        endpoints: List[str] = []
        if path.endswith((".json", "api-docs")) or "openapi" in low or "swagger" in low:
            if "openapi" not in low and "swagger" not in low and '"paths"' not in low:
                continue
            try:
                spec = _json.loads(text)
                for p, ops in (spec.get("paths") or {}).items():
                    if isinstance(ops, dict):
                        for method in ops:
                            if method.lower() in ("get", "post", "put", "delete"):
                                endpoints.append(f"{method.upper()} {p}")
            except Exception:
                endpoints = []
        elif "graphql" in path:
            if "graphql" not in low and "query" not in low:
                continue
            endpoints = ["POST /graphql"]
        else:
            if "swagger" not in low and "openapi" not in low:
                continue
        info["doc_url"] = url
        info["endpoint_count"] = len(endpoints)
        info["endpoints"] = endpoints[:200]
        findings.append(_finding(
            "web_probe", "api_security", "WEB-API-DOC-EXPOSED", url, "fail",
            "medium",
            f"接口文档对外暴露：{url}",
            f"可未授权访问接口文档（{len(endpoints)} 个接口被枚举），"
            "可能帮助攻击者摸清接口面；建议生产环境关闭文档或加访问控制。",
            path))
        # 抽样验证未鉴权访问（仅 1 个 GET 且无路径参数）
        sample = next((e for e in endpoints
                       if e.startswith("GET ") and "{" not in e), "")
        if sample:
            api_path = sample.split(" ", 1)[1]
            try:
                st2, _h2, b2, _f2 = _fetch(base + api_path, ctx, cancel_check,
                                         headers, timeout)
            except Exception:
                st2, b2 = 0, b""
            if st2 == 200 and b2 and b"error" not in b2[:200].lower():
                info["unauth_sample"] = sample
                findings.append(_finding(
                    "web_probe", "api_security", "WEB-API-NOAUTH", base + api_path,
                    "fail", "high",
                    f"接口可未鉴权访问：{sample}",
                    "根据公开文档抽样请求接口返回 200 且数据非空，"
                    "疑似缺少身份鉴别/访问控制（3-6-1-002）；须人工复核确认。",
                    sample))
        break
    return findings, info


def _finding(source_type: str, category: str, rule_id: str, target: str,
             verdict: str, severity: str, title: str,
             evidence_summary: str, samples: str = "") -> Dict[str, Any]:
    return {
        "source_type": source_type,
        "category": category,
        "rule_id": rule_id,
        "item_code": "",
        "target_text": target,
        "verdict": verdict,
        "severity": severity,
        "title": title,
        "evidence_summary": evidence_summary,
        "samples": samples,
    }


def _fetch(url: str, ctx: ssl.SSLContext, cancel_check=None, extra_headers=None,
           timeout: float = None):
    """单次 GET：返回 (status, headers, body_bytes, final_url)。"""
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if extra_headers:
        hdrs.update({str(k): str(v) for k, v in extra_headers.items()})
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout or TIMEOUT, context=ctx) as resp:
        if cancel_check is not None and cancel_check():
            raise WebProbeAborted()
        status = resp.status
        headers = resp.headers
        body = resp.read(BODY_READ_LIMIT)
        final_url = resp.geturl()
        return status, headers, body, final_url


def probe(url: str, cancel_check: Optional[Callable[[], bool]] = None,
          probe_level: str = "standard", rules_dir: str = "",
          headers: Dict[str, str] = None, timeout: float = None,
          retries: int = 0) -> Dict[str, Any]:
    """探测单个 URL

    Args:
        probe_level: passive / standard / deep（deep 含字典路径与参数级轻量探测）
        rules_dir: D11 路径字典目录（rules/）

    Raises:
        ValueError: URL 非法
        WebProbeAborted: 取消
        urllib.error.URLError / OSError: 网络失败（由调用方降级提示）
    """
    if probe_level not in PROBE_LEVELS:
        probe_level = "standard"
    started = time.monotonic()
    url = normalize_url(url)
    parsed = urllib.parse.urlparse(url)
    is_https = parsed.scheme == "https"

    if cancel_check is not None and cancel_check():
        raise WebProbeAborted()

    req_headers = dict(headers or {})
    ctx = ssl.create_default_context()
    findings: List[Dict[str, Any]] = []
    server = ""
    status = 0
    headers = None
    body = b""

    try:
        status, headers, body, final_url = _fetch(
            url, ctx, cancel_check, req_headers, timeout)
    except ssl.SSLCertVerificationError as e:
        # HTTPS 证书校验失败：产出 finding 后按不校验重试获取响应
        findings.append(_finding(
            "web_probe", "tls", "WEB-TLS-CERT", url, "fail", "medium",
            f"{url} HTTPS 证书校验失败", f"TLS 证书验证错误：{e}"))
        ctx = ssl._create_unverified_context()
        status, headers, body, final_url = _fetch(
            url, ctx, cancel_check, req_headers, timeout)
    finally:
        if cancel_check is not None and cancel_check():
            raise WebProbeAborted()

    server = headers.get("Server", "") or ""
    powered = headers.get("X-Powered-By", "") or ""

    if not is_https:
        findings.append(_finding(
            "web_probe", "tls", "WEB-PLAIN-HTTP", url, "fail", "medium",
            f"{url} 使用明文 HTTP 传输",
            "目标以 http:// 对外提供服务，传输层未加密；建议启用 HTTPS 并重定向明文请求。"))

    if server:
        findings.append(_finding(
            "web_probe", "vulnerability", "WEB-SERVER-BANNER", url, "partial", "low",
            f"{url} 服务器版本信息泄露",
            f"响应头 Server 泄露组件与版本信息：{server}；建议移除版本号或统一由反代返回。",
            server))
    if powered:
        findings.append(_finding(
            "web_probe", "vulnerability", "WEB-POWERED-BY", url, "partial", "low",
            f"{url} X-Powered-By 版本信息泄露",
            f"响应头 X-Powered-By 泄露技术栈信息：{powered}", powered))

    lower_headers = {k.lower(): v for k, v in headers.items()}
    for header, desc in SECURITY_HEADERS:
        if header == "Strict-Transport-Security" and not is_https:
            continue
        if header.lower() not in lower_headers:
            findings.append(_finding(
                "web_probe", "config_baseline",
                f"WEB-HEADER-{header.upper().replace('-', '_')}", url,
                "fail", "low",
                f"{url} 缺失安全响应头 {header}",
                f"{desc}；建议按安全基线补齐该响应头。", header))

    # ---- D7：响应体敏感信息检测（standard 及以上，复用层次 A 规则） ----
    if probe_level in ("standard", "deep") and body:
        try:
            from sensitive_scanner import load_sensitive_patterns, _PatternScanner
            text_body = body.decode(errors="replace")
            scanners = [_PatternScanner(p) for p in load_sensitive_patterns()]
            for s in scanners:
                s.feed(text_body, 1)
            for s in scanners:
                if s.hits > 0:
                    findings.append(_finding(
                        "web_probe", "sensitive_storage",
                        f"WEB-BODY-{s.spec['id']}", url, "fail", "medium",
                        f"{url} 响应体检出 {s.spec['name']}（{s.hits} 处）",
                        f"响应体命中 {s.hits} 处{ s.spec['name'] }；"
                        f"脱敏样例：{'、'.join(s.samples) if s.samples else '-'}；"
                        "请确认页面是否存在数据越权展示。",
                        "、".join(s.samples)))
        except Exception:
            pass  # 敏感检测降级不影响主流程

    # ---- D8：Cookie 安全属性 ----
    cookies = headers.get_all("Set-Cookie") or []
    cookie_issues = []
    for cookie in cookies:
        low = cookie.lower()
        missing = []
        if is_https and "secure" not in low:
            missing.append("Secure")
        if "httponly" not in low:
            missing.append("HttpOnly")
        if "samesite" not in low:
            missing.append("SameSite")
        if missing:
            cookie_issues.append((cookie.split(";")[0], "、".join(missing)))
    if cookie_issues:
        sample = "；".join(f"{name} 缺 {attr}" for name, attr in cookie_issues[:3])
        findings.append(_finding(
            "web_probe", "config_baseline", "WEB-COOKIE-ATTR", url, "fail", "medium",
            f"{url} Cookie 安全属性缺失",
            f"检测到 {len(cookie_issues)} 个 Cookie 属性缺失：{sample}。",
            cookie_issues[0][0]))

    # ---- D9：CORS 宽泛配置 ----
    acao = lower_headers.get("access-control-allow-origin")
    acac = lower_headers.get("access-control-allow-credentials")
    if acao == "*" and acac == "true":
        findings.append(_finding(
            "web_probe", "config_baseline", "WEB-CORS-WILDCARD", url, "fail", "medium",
            f"{url} CORS 宽泛配置",
            "Access-Control-Allow-Origin=* 且 Allow-Credentials=true，"
            "存在跨域凭证泄露风险；建议收敛允许来源。"))

    # ---- D11：敏感路径字典探测（deep） ----
    if probe_level == "deep":
        base = f"{parsed.scheme}://{parsed.netloc}"
        paths = load_probe_paths(rules_dir) if rules_dir else list(DEFAULT_PROBE_PATHS)
        for p in paths:
            if cancel_check is not None and cancel_check():
                raise WebProbeAborted()
            try:
                ps, ph, pb, _ = _fetch(base + p, ctx, cancel_check)
            except Exception:
                continue
            if ps == 200 and len(pb) > 0:
                findings.append(_finding(
                    "web_probe", "vulnerability", f"WEB-PATH-{p.strip('/').replace('/', '_') or 'ROOT'}",
                    base + p, "fail", "high",
                    f"{base}{p} 敏感路径可访问",
                    f"路径 {p} 返回 200 且内容非空（{len(pb)} 字节），"
                    "可能泄露源码/配置/管理入口；请人工确认内容。", p[:40]))

        # ---- D12：参数级注入轻量探测（deep；仅 GET 已有参数，限量） ----
        query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        for name, value in query[:MAX_INJECT_PARAMS]:
            if cancel_check is not None and cancel_check():
                raise WebProbeAborted()
            probes = [
                ("WEB-SQLI-PROBE", "vulnerability", "high", "SQL 注入特征",
                 value + "'", lambda b: bool(_SQLI_ERROR_RE.search(b))),
                ("WEB-TRAVERSAL-PROBE", "vulnerability", "high", "路径穿越特征",
                 "../../../../etc/passwd", lambda b: bool(_TRAVERSAL_RE.search(b))),
                ("WEB-XSS-REFLECT", "vulnerability", "medium", "XSS 反射",
                 _XSS_MARKER, lambda b: _XSS_MARKER in b),
            ]
            for rule_id, category, severity, label, payload, matcher in probes:
                try:
                    test_q = urllib.parse.urlencode(
                        [(k, payload if k == name else v) for k, v in query])
                    test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{test_q}"
                    _st, _h, pb, _f = _fetch(test_url, ctx, cancel_check)
                except Exception:
                    continue
                if matcher(pb.decode(errors="replace")):
                    findings.append(_finding(
                        "web_probe", category, rule_id, test_url, "fail", severity,
                        f"{url} 参数 {name} 存在{label}",
                        f"参数 {name} 注入探测载荷后响应命中{label}特征；"
                        "仅为草稿判定，须人工复核确认（含误报可能）。",
                        payload[:60]))

    # ---- A：接口暴露面核查（standard / deep，对应 3-6 数据接口安全） ----
    api_info = {"doc_url": "", "endpoint_count": 0, "endpoints": [],
                "unauth_sample": ""}
    if probe_level in ("standard", "deep"):
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        try:
            api_findings, api_info = probe_api_surface(
                base_url, ctx, cancel_check, req_headers, timeout)
            findings.extend(api_findings)
        except WebProbeAborted:
            raise
        except Exception:
            pass

    return {
        "final_url": url,
        "status": status,
        "server": server,
        "findings": findings,
        "api_surface": api_info,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


def probe_many(urls: List[str], probe_level: str = "standard",
               concurrency: int = 3, delay: float = 0.3,
               retries: int = 1, headers: Dict[str, str] = None,
               rules_dir: str = "", cancel_check=None,
               progress=None) -> List[Dict[str, Any]]:
    """批量接口/站点探测（P0-3）：并发 + 限速 + 重试，单目标失败不影响整体。"""
    import time as _time
    from concurrent.futures import ThreadPoolExecutor, as_completed
    results: List[Dict[str, Any]] = []
    semaphore = threading.Semaphore(max(1, int(concurrency)))

    def _one(target):
        if cancel_check and cancel_check():
            return {"url": target, "error": "已取消"}
        attempts = max(0, int(retries)) + 1
        last_err = ""
        for attempt in range(attempts):
            with semaphore:
                _time.sleep(max(0.0, float(delay)))
                try:
                    if progress:
                        progress(f"探测 {target}（第 {attempt + 1}/{attempts} 次）")
                    res = probe(target, cancel_check=cancel_check,
                                probe_level=probe_level, rules_dir=rules_dir,
                                headers=headers)
                    res["url"] = target
                    return res
                except WebProbeAborted:
                    return {"url": target, "error": "已取消"}
                except Exception as e:
                    last_err = str(e)[:200]
        return {"url": target, "error": last_err or "探测失败"}

    with ThreadPoolExecutor(max_workers=max(1, int(concurrency))) as pool:
        futures = [pool.submit(_one, u) for u in urls]
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as e:
                results.append({"url": "", "error": str(e)[:200]})
    return results


def load_url_list(path: str) -> List[str]:
    """URL 批量清单导入：支持 每行一个 URL 的 .txt，或 CSV（含 url 列）。"""
    urls: List[str] = []
    if path.lower().endswith(".csv"):
        import csv as _csv
        with open(path, encoding="utf-8-sig", newline="") as fh:
            reader = _csv.DictReader(fh)
            key = None
            if reader.fieldnames:
                for cand in ("url", "URL", "地址", "目标"):
                    if cand in reader.fieldnames:
                        key = cand
                        break
            for row in reader:
                val = (row.get(key) if key else next(iter(row.values()), "")) or ""
                if str(val).strip():
                    urls.append(str(val).strip())
    else:
        with open(path, encoding="utf-8-sig") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    urls.append(line)
    return urls
