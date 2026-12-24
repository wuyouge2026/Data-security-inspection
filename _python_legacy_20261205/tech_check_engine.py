"""
技术核查引擎（层次 A P1）

覆盖能力：
- A1 配置基线核查：MySQL 配置文件、Windows 密码策略导出（secedit / net accounts）
- A2 账号权限分析：MySQL 账号清单（CSV/TSV）、SQL 导出（CREATE USER/GRANT）、
  Windows 本地账号 CSV

设计约束（与《层次A技术核查可行性分析》一致）：
- 零 PyQt 依赖：引擎为纯 Python 业务逻辑，可在无 GUI 环境独立运行与测试
- 零第三方依赖：仅使用 Python 标准库（re / json / hashlib / csv / io）
- 解析失败必须降级：任何异常都转化为 error 级 finding，不向 UI 抛出
- 自动判定仅为草稿：所有结果须评估员人工复核确认后才作为评估依据
- 规则库外置：rules/*.json 随包分发，带版本号，支持离线替换更新
- 每条规则必须挂接题库题项（item_code），保证评估依据可溯
"""

import csv
import hashlib
import io
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

#: 单文件解析大小上限（A1/A2 取证文件均为小体量导出，超限直接判定异常）
MAX_PARSE_BYTES = 20 * 1024 * 1024

#: 判定状态（英文键用于存储与聚合）
VERDICT_PASS = "pass"
VERDICT_PARTIAL = "partial"
VERDICT_FAIL = "fail"
VERDICT_NOT_FOUND = "not_found"
VERDICT_ERROR = "error"

#: 判定状态中文显示与严重度排序（数值越大越差，用于题项级聚合取最差）
VERDICT_LABELS = {
    VERDICT_PASS: "符合",
    VERDICT_PARTIAL: "部分符合",
    VERDICT_FAIL: "不符合",
    VERDICT_NOT_FOUND: "需人工核查",
    VERDICT_ERROR: "核查异常",
}
VERDICT_SEVERITY = {
    VERDICT_PASS: 0,
    VERDICT_PARTIAL: 1,
    VERDICT_NOT_FOUND: 2,
    VERDICT_FAIL: 3,
    VERDICT_ERROR: 4,
}

#: 规则库目录解析（兼容开发环境 / PyInstaller 打包环境）
_RULES_ENV_KEYS = ("DSRA_RULES_DIR",)


def get_rules_dir() -> str:
    """解析规则库目录。

    优先级：环境变量 > PyInstaller 解包目录 > 可执行文件同目录 > 源码目录。
    """
    for env_key in _RULES_ENV_KEYS:
        env_val = os.environ.get(env_key)
        if env_val and os.path.isdir(env_val):
            return env_val

    candidates: List[str] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(os.path.join(meipass, "rules"))
    if getattr(sys, "frozen", False):
        candidates.append(os.path.join(os.path.dirname(sys.executable), "rules"))
    candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules"))

    for cand in candidates:
        if os.path.isdir(cand):
            return cand
    return candidates[-1]


# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------

@dataclass
class CheckFinding:
    """单条规则核查发现"""
    rule_id: str
    rule_name: str
    item_code: str
    verdict: str  # pass / partial / fail / not_found / error
    detail: str = ""
    advice: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "item_code": self.item_code,
            "verdict": self.verdict,
            "verdict_label": VERDICT_LABELS.get(self.verdict, self.verdict),
            "detail": self.detail,
            "advice": self.advice,
        }


@dataclass
class TechCheckResult:
    """一次技术核查的完整结果"""
    check_type: str = "unknown"          # config_baseline / account_privilege / unknown
    file_name: str = ""
    file_hash: str = ""
    rule_set_names: List[str] = field(default_factory=list)
    rule_set_version: str = ""
    findings: List[CheckFinding] = field(default_factory=list)
    file_error: str = ""                 # 文件级异常（无法读取/超限等）

    def summary(self) -> Dict[str, int]:
        counts = {VERDICT_PASS: 0, VERDICT_PARTIAL: 0, VERDICT_FAIL: 0,
                  VERDICT_NOT_FOUND: 0, VERDICT_ERROR: 0}
        for f in self.findings:
            counts[f.verdict] = counts.get(f.verdict, 0) + 1
        counts["total"] = len(self.findings)
        return counts

    def item_verdicts(self) -> Dict[str, Dict[str, Any]]:
        """题项级判定聚合：同一题项取最差判定，并汇总命中规则与依据。"""
        agg: Dict[str, Dict[str, Any]] = {}
        for f in self.findings:
            if not f.item_code:
                continue
            slot = agg.setdefault(f.item_code, {
                "verdict": VERDICT_PASS,
                "rule_ids": [],
                "details": [],
                "advice": "",
            })
            if VERDICT_SEVERITY.get(f.verdict, 4) > VERDICT_SEVERITY.get(slot["verdict"], 0):
                slot["verdict"] = f.verdict
                slot["advice"] = f.advice or slot["advice"]
            if f.rule_id not in slot["rule_ids"]:
                slot["rule_ids"].append(f.rule_id)
            if f.detail and f.detail not in slot["details"]:
                slot["details"].append(f.detail)
        for slot in agg.values():
            slot["verdict_label"] = VERDICT_LABELS.get(slot["verdict"], slot["verdict"])
            slot["detail"] = "；".join(slot["details"][:5])
        return agg


# ---------------------------------------------------------------------------
# 规则库加载
# ---------------------------------------------------------------------------

def load_rule_sets(rules_dir: str = None) -> List[Dict[str, Any]]:
    """加载 rules 目录下全部规则集文件。

    单个文件损坏时跳过该文件（记录到返回结构外层由调用方忽略），
    保证引擎不因规则库问题而不可用。
    """
    rule_dir = rules_dir or get_rules_dir()
    rule_sets: List[Dict[str, Any]] = []
    if not os.path.isdir(rule_dir):
        return rule_sets
    for name in sorted(os.listdir(rule_dir)):
        if not name.lower().endswith(".json"):
            continue
        path = os.path.join(rule_dir, name)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and data.get("rule_set"):
                data["_file"] = name
                rule_sets.append(data)
        except Exception:
            continue
    return rule_sets


# ---------------------------------------------------------------------------
# 文本与文件工具
# ---------------------------------------------------------------------------

def _read_text_loose(raw: bytes) -> str:
    """宽松编码读取：BOM → UTF-8 → GBK → Latin-1（替换错误），兼容现场导出文件编码混杂。"""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    for enc in ("utf-8", "gbk"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", errors="replace")


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _norm_value(value: str) -> str:
    """配置值归一化：去引号/空白/注释、统一小写。"""
    if value is None:
        return ""
    v = value.strip().strip("'\"").strip()
    # 去掉行内注释
    for marker in ("#", ";"):
        idx = v.find(marker)
        if idx > -1:
            v = v[:idx]
    return v.strip().lower()


def _to_number(value: str) -> Optional[float]:
    v = _norm_value(value)
    if not v:
        return None
    try:
        return float(v)
    except ValueError:
        return None


def _truthy(value: str) -> bool:
    return _norm_value(value) in ("1", "on", "yes", "true", "enabled", "启用", "已启用", "是")


# ---------------------------------------------------------------------------
# 解析器：从取证文件抽取"事实"，规则评估与解析分离
# ---------------------------------------------------------------------------

def _parse_ini_facts(text: str) -> Dict[str, Any]:
    """解析 [section] 配置：兼容 key=value（my.ini/my.cnf）与空格指令式（nginx ssl_protocols ...;）。"""
    facts: Dict[str, Any] = {"pairs": {}, "raw": text}
    section = ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        m = re.match(r"^\[([^\]]+)\]", line)
        if m:
            section = m.group(1).strip().lower()
            continue
        if "=" in line:
            key, _, val = line.partition("=")
            key = key.strip().lower()
            if key:
                facts["pairs"][(section, key)] = val.strip()
            continue
        # 空格分隔指令式（nginx/apache：ssl_protocols TLSv1.2 TLSv1.3;）
        parts = line.split(None, 1)
        if len(parts) == 2 and re.match(r"^[A-Za-z_][\w.\-]*$", parts[0]):
            key = parts[0].lower()
            facts["pairs"][(section, key)] = parts[1].strip().rstrip(";").strip()
    return facts


#: Windows 密码策略键名归一化（secedit 英文键 / net accounts 中英文键 → 统一键）
_WIN_POLICY_KEY_ALIAS = {
    "minimumpasswordlength": "min_pwd_len",
    "密码长度最小值": "min_pwd_len",
    "passwordcomplexity": "pwd_complexity",
    "密码复杂性要求": "pwd_complexity",
    "mustchangepasswordatnextlogon": None,
    "maximumpasswordage": "max_pwd_age",
    "密码最长使用期限(天)": "max_pwd_age",
    "maximum password age (days)": "max_pwd_age",
    "minimumpasswordage": "min_pwd_age",
    "密码最短使用期限(天)": "min_pwd_age",
    "minimum password age (days)": "min_pwd_age",
    "lockoutbadcount": "lockout_threshold",
    "锁定阈值": "lockout_threshold",
    "帐户锁定阈值": "lockout_threshold",
    "账户锁定阈值": "lockout_threshold",
    "lockout threshold": "lockout_threshold",
}


def _parse_kv_text_facts(text: str) -> Dict[str, Any]:
    """解析松散 key=value / key: value 行（secedit 导出、net accounts 输出）。"""
    facts: Dict[str, Any] = {"pairs": {}, "raw": text}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^([^=:]{1,80}?)[=:]\s*(.+)$", line)
        if not m:
            continue
        # 全角括号/冒号归一为半角（兼容中文 Windows net accounts 输出）
        raw_key = (m.group(1).strip()
                   .replace("（", "(").replace("）", ")")
                   .replace("：", ":"))
        val = m.group(2).strip()
        key_l = raw_key.lower()
        norm_key = _WIN_POLICY_KEY_ALIAS.get(key_l)
        if norm_key is None:
            norm_key = _WIN_POLICY_KEY_ALIAS.get(raw_key)
        if norm_key:
            facts["pairs"][norm_key] = val
    return facts


def _parse_csv_table_facts(text: str) -> Dict[str, Any]:
    """解析带表头的 CSV/TSV 表（账号清单导出）。"""
    sample = text[:8192]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        delimiter = dialect.delimiter
    except Exception:
        delimiter = "," if text.count(",") >= text.count("\t") else "\t"

    rows: List[Dict[str, str]] = []
    columns: List[str] = []
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    for i, cells in enumerate(reader):
        cells = [c.strip() for c in cells]
        if not any(cells):
            continue
        if i == 0:
            columns = [c.lower() for c in cells]
            continue
        row = {columns[j]: cells[j] for j in range(min(len(columns), len(cells)))} \
            if columns else {f"col{j}": cells[j] for j in range(len(cells))}
        rows.append(row)
    return {"columns": columns, "rows": rows, "raw": text}


def _parse_log_facts(text: str) -> Dict[str, Any]:
    """解析审计日志样本：时间戳抽取、CSV 列识别、行统计、登录失败事件。

    支持两类形态：
    - CSV/TSV 表格日志（带表头）：列要素检查 + 逐行时间戳抽取
    - 文本行式日志：直接正则抽取时间戳与失败事件
    """
    from datetime import datetime

    facts: Dict[str, Any] = {"columns": [], "rows": 0, "timestamps": [], "raw": text}

    # 登录失败类事件特征（中英文常见写法）
    fail_re = re.compile(
        r"登录失败|密码错误|鉴权失败|认证失败|failed\s+(?:password|login)"
        r"|authentication\s+fail|invalid\s+password|login\s+incorrect",
        re.IGNORECASE,
    )
    facts["failure_events"] = len(fail_re.findall(text))

    # 时间戳抽取（ISO 斜杠/连字符日期 + Apache 风格）
    date_re = re.compile(
        r"(?<!\d)(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?:[ T]\d{1,2}:\d{2}(?::\d{2})?)?"
    )
    dates = set()
    for m in date_re.finditer(text):
        try:
            dates.add(datetime(int(m.group(1)), int(m.group(2)), int(m.group(3))).date())
        except ValueError:
            continue
    facts["timestamps"] = sorted(dates)

    # CSV 表格日志识别（首行分隔列数>=2 即按表格处理，行数统计供覆盖性判定）
    head = text.splitlines()[0] if text.splitlines() else ""
    sep = "," if head.count(",") >= head.count("\t") else "\t"
    if head.count(sep) >= 1:
        try:
            rows = list(csv.reader(io.StringIO(text), delimiter=sep))
            if len(rows) >= 2:
                facts["columns"] = [c.strip().lower() for c in rows[0] if c.strip()]
                facts["rows"] = sum(1 for r in rows[1:] if any(c.strip() for c in r))
        except Exception:
            pass
    return facts


def _parse_sql_facts(text: str) -> Dict[str, Any]:
    """解析 SQL 导出中的账号语句（CREATE USER / GRANT）。"""
    create_users = []
    for m in re.finditer(
        r"CREATE\s+USER\s+(?:IF\s+NOT\s+EXISTS\s+)?`?([^'`\s]+)`?@`?([^'`\s]+)`?"
        r"(?:\s+IDENTIFIED\s+BY\s+(?:PASSWORD\s+)?'([^']*)')?",
        text, re.IGNORECASE,
    ):
        create_users.append({
            "user": m.group(1),
            "host": m.group(2).strip("`'\""),
            "password": m.group(3) or "",
        })
    grants = []
    for m in re.finditer(
        r"GRANT\s+(.+?)\s+ON\s+(.+?)\s+TO\s+(?:`?([^'`\s;]+)`?)@`?([^'`\s;]+)`?",
        text, re.IGNORECASE | re.DOTALL,
    ):
        grants.append({
            "privileges": m.group(1),
            "object": m.group(2),
            "user": m.group(3),
            "host": m.group(4).strip("`'\""),
        })
    return {"create_users": create_users, "grants": grants, "raw": text}


#: 解析器类型 → 事实抽取函数
_PARSERS = {
    "ini": _parse_ini_facts,
    "kv_text": _parse_kv_text_facts,
    "csv_table": _parse_csv_table_facts,
    "sql_text": _parse_sql_facts,
    "log_text": _parse_log_facts,
}

#: 日志要素列名别名（中文/英文常见导出头 → 统一要素键）
_LOG_COLUMN_ALIAS = {
    "time": {"time", "timestamp", "datetime", "date", "操作时间", "时间", "登录时间", "eventtime"},
    "user": {"user", "username", "account", "login", "user_name", "账号", "用户", "操作账号", "操作人", "用户名"},
    "ip": {"ip", "src_ip", "source_ip", "client_ip", "host", "ip地址", "ip地址", "客户端ip", "源地址", "源ip"},
    "operation": {"action", "operation", "event", "operation_type", "操作", "事件", "行为", "操作类型", "处理方式"},
}


# ---------------------------------------------------------------------------
# 规则评估
# ---------------------------------------------------------------------------

def _eval_kv_rule(rule: Dict[str, Any], facts: Dict[str, Any]) -> CheckFinding:
    """key=value 规则：按 section+key 取值并比较。"""
    key = str(rule.get("key", "")).lower()
    section = str(rule.get("section", "")).lower() or None
    pairs = facts.get("pairs", {})

    # 键兼容两种解析器：ini 解析器键为 (section, key) 元组，kv_text 解析器键为字符串
    def _key_name(k):
        return k[1] if isinstance(k, tuple) else k

    value = None
    if section is None:
        for k, v in pairs.items():
            if _key_name(k) == key:
                value = v
                break
    else:
        for k, v in pairs.items():
            if isinstance(k, tuple) and k[0] == section and _key_name(k) == key:
                value = v
                break
            if not isinstance(k, tuple) and _key_name(k) == key:
                value = v
                break

    missing_as = rule.get("missing_as", VERDICT_NOT_FOUND)
    if value is None:
        return CheckFinding(
            rule.get("id", "?"), rule.get("name", ""), rule.get("item_code", ""),
            missing_as, detail=f"配置项 {rule.get('key')} 未在文件中发现",
            advice=rule.get("advice", ""),
        )

    op = rule.get("op", "in_values")
    verdict = VERDICT_NOT_FOUND
    if op == "in_values":
        values = [str(v).lower() for v in rule.get("values", [])]
        alt = [str(v).lower() for v in rule.get("partial_values", [])]
        nv = _norm_value(value)
        if _truthy(value) and any(v in ("on", "1", "yes", "true") for v in values):
            verdict = VERDICT_PASS
        elif nv in values:
            verdict = VERDICT_PASS
        elif nv in alt:
            verdict = VERDICT_PARTIAL
        else:
            verdict = VERDICT_FAIL
    elif op == "not_in_values":
        values = [str(v).lower() for v in rule.get("values", [])]
        alt = [str(v).lower() for v in rule.get("partial_values", [])]
        nv = _norm_value(value)
        if nv in values:
            verdict = VERDICT_FAIL
        elif nv in alt:
            verdict = VERDICT_PARTIAL
        else:
            verdict = VERDICT_PASS
    elif op == "tokens_banned":
        # 值按非字母数字拆分后检查：命中禁用项→fail；命中强算法项→pass；否则 partial
        tokens = set(t for t in re.split(r"[^a-z0-9.]+", _norm_value(value)) if t)
        banned = [str(t).lower() for t in rule.get("banned", [])]
        strong = [str(t).lower() for t in rule.get("required_strong", [])]
        hit_banned = [t for t in banned if t in tokens]
        if hit_banned:
            verdict = VERDICT_FAIL
        elif any(t in tokens for t in strong):
            verdict = VERDICT_PASS
        else:
            verdict = rule.get("no_strong_as", VERDICT_PARTIAL)
        detail = rule.get("detail_template", "配置项 {key} 当前值：{value}").format(
            key=rule.get("key"), value=value)
        if hit_banned:
            detail += f"（命中禁用项：{ '、'.join(hit_banned) }）"
        return CheckFinding(rule.get("id", "?"), rule.get("name", ""),
                            rule.get("item_code", ""), verdict, detail=detail,
                            advice=rule.get("advice", ""))
    elif op == "range":
        num = _to_number(value)
        lo = float(rule.get("min", 0))
        hi = float(rule.get("max", float("inf")))
        if num is None:
            verdict = VERDICT_ERROR
        elif num == 0 and rule.get("zero_means_fail", False):
            verdict = VERDICT_FAIL
        elif lo <= num <= hi:
            verdict = VERDICT_PASS
        elif num > hi:
            verdict = VERDICT_PARTIAL
        else:
            verdict = VERDICT_FAIL
    elif op in ("ge", "le", "gt", "lt"):
        num = _to_number(value)
        threshold = float(rule.get("threshold", 0))
        partial_threshold = rule.get("partial_threshold")
        if num is None:
            verdict = VERDICT_ERROR
        else:
            ops = {
                "ge": (lambda n: n >= threshold),
                "gt": (lambda n: n > threshold),
                "le": (lambda n: n <= threshold),
                "lt": (lambda n: n < threshold),
            }
            verdict = VERDICT_PASS if ops[op](num) else VERDICT_FAIL
            if verdict == VERDICT_FAIL and partial_threshold is not None:
                p_ops = {
                    "ge": (lambda n: n >= float(partial_threshold)),
                    "le": (lambda n: n <= float(partial_threshold)),
                }
                if op in p_ops and p_ops[op](num):
                    verdict = VERDICT_PARTIAL

    detail = rule.get("detail_template", "配置项 {key} 当前值：{value}").format(
        key=rule.get("key"), value=value)
    return CheckFinding(
        rule.get("id", "?"), rule.get("name", ""), rule.get("item_code", ""),
        verdict, detail=detail, advice=rule.get("advice", ""),
    )


def _eval_contains_rule(rule: Dict[str, Any], facts: Dict[str, Any]) -> CheckFinding:
    """文本包含规则：raw 文本中必须出现特征（如安全组件、审计插件）。"""
    pattern = rule.get("pattern", "")
    raw = facts.get("raw", "")
    found = bool(re.search(pattern, raw, re.IGNORECASE)) if pattern else False
    verdict = VERDICT_PASS if found else rule.get("missing_as", VERDICT_PARTIAL)
    detail = (f"已发现特征「{rule.get('name', pattern)}」" if found
              else f"未发现特征「{rule.get('name', pattern)}」，请人工核实")
    return CheckFinding(
        rule.get("id", "?"), rule.get("name", ""), rule.get("item_code", ""),
        verdict, detail=detail, advice=rule.get("advice", ""),
    )


def _match_account_row(rule: Dict[str, Any], row: Dict[str, str]) -> bool:
    """账号规则单行条件匹配（列名小写、值宽松比较）。"""
    cond = rule.get("row_condition", {})
    for col, expected in cond.items():
        actual = str(row.get(col.lower(), "")).strip().lower()
        if str(expected).lower() == "__empty__":
            if actual != "":
                return False
        elif str(expected).lower() == "__not_empty__":
            if actual == "":
                return False
        elif actual != str(expected).lower():
            return False
    excludes = rule.get("row_condition_excludes", {})
    for col, banned in excludes.items():
        actual = str(row.get(col.lower(), "")).strip().lower()
        if actual in [str(b).lower() for b in banned]:
            return False
    return True


#: 内置系统账号（不参与"过度授权"判定）
_MYSQL_SYSTEM_USERS = ("root", "mysql.sys", "mysql.session", "mysql.infoschema",
                       "mysql.infra", "mysql", "debian-sys-maint")


def _eval_table_rows_rule(rule: Dict[str, Any], facts: Dict[str, Any]) -> CheckFinding:
    """表行规则：对 CSV 每行匹配条件，命中行数>0 判定违规。"""
    rows = facts.get("rows", [])
    columns = set(facts.get("columns") or [])
    # 条件列在文件中不存在 → 无法判定，降级为需人工核查（禁止把缺失列误判为空值违规）
    for col in list(rule.get("row_condition", {}).keys()) + list(rule.get("row_condition_excludes", {}).keys()):
        if col.lower() not in columns:
            return CheckFinding(
                rule.get("id", "?"), rule.get("name", ""), rule.get("item_code", ""),
                VERDICT_NOT_FOUND,
                detail=f"文件缺少判定所需列「{col}」，请确认导出内容后人工核查",
            )
    hits = []
    for row in rows:
        if _match_account_row(rule, row):
            ident = row.get("user") or row.get("username") or row.get("name") or "?"
            host = row.get("host", "")
            hits.append(f"{ident}@{host}" if host else str(ident))
    if not hits:
        return CheckFinding(
            rule.get("id", "?"), rule.get("name", ""), rule.get("item_code", ""),
            VERDICT_PASS, detail="未发现命中该风险的账号记录",
        )
    sample = "、".join(hits[:5]) + ("…" if len(hits) > 5 else "")
    verdict = rule.get("hit_verdict", VERDICT_FAIL)
    return CheckFinding(
        rule.get("id", "?"), rule.get("name", ""), rule.get("item_code", ""),
        verdict, detail=f"命中 {len(hits)} 个账号：{sample}", advice=rule.get("advice", ""),
    )


def _eval_sql_rule(rule: Dict[str, Any], facts: Dict[str, Any]) -> CheckFinding:
    """SQL 导出规则：CREATE USER / GRANT 语句检查。"""
    kind = rule.get("sql_kind", "create_user")
    check = rule.get("check", "")
    issues = []
    if kind == "create_user":
        for u in facts.get("create_users", []):
            pwd = str(u.get("password", ""))
            if (not check or check == "empty_password") and pwd == "":
                issues.append(f"{u['user']}@{u['host']}（空口令）")
            if (not check or check == "wild_host") and u.get("host") in ("%", "*"):
                issues.append(f"{u['user']}@{u['host']}（允许任意主机连接）")
    elif kind == "grant":
        for g in facts.get("grants", []):
            privs = str(g.get("privileges", "")).upper()
            if "ALL PRIVILEGES" in privs or re.search(r"\bSUPER\b", privs):
                issues.append(f"{g['user']}@{g['host']}（{g.get('object', '*.*')} 高权限授予）")
    if not issues:
        return CheckFinding(
            rule.get("id", "?"), rule.get("name", ""), rule.get("item_code", ""),
            VERDICT_PASS, detail="未发现命中该风险的账号语句",
        )
    sample = "；".join(dict.fromkeys(issues[:5]))
    return CheckFinding(
        rule.get("id", "?"), rule.get("name", ""), rule.get("item_code", ""),
        rule.get("hit_verdict", VERDICT_FAIL),
        detail=f"命中 {len(issues)} 处：{sample}", advice=rule.get("advice", ""),
    )


def _eval_log_rule(rule: Dict[str, Any], facts: Dict[str, Any]) -> CheckFinding:
    """日志核查规则：时间跨度 / 要素完整性 / 审计覆盖 / 异常事件存在性。"""
    kind = rule.get("log_check", "")

    if kind == "time_span_days":
        ts = facts.get("timestamps") or []
        if len(ts) < 2:
            return CheckFinding(
                rule.get("id", "?"), rule.get("name", ""), rule.get("item_code", ""),
                VERDICT_NOT_FOUND,
                detail="样本中未解析出足够的时间戳，无法核算留存跨度",
                advice=rule.get("advice", ""))
        span = (ts[-1] - ts[0]).days
        min_days = int(rule.get("min_days", 180))
        if span >= min_days:
            verdict, extra = VERDICT_PASS, f"样本时间跨度 {span} 天，满足 {min_days} 天留存要求"
        else:
            verdict, extra = VERDICT_PARTIAL, (
                f"样本时间跨度仅 {span} 天，不足 {min_days} 天；"
                "样本导出范围有限时请人工核实系统实际留存策略")
        return CheckFinding(rule.get("id", "?"), rule.get("name", ""),
                            rule.get("item_code", ""), verdict, detail=extra,
                            advice=rule.get("advice", ""))

    if kind == "required_columns":
        columns = set(facts.get("columns") or [])
        if not columns:
            return CheckFinding(
                rule.get("id", "?"), rule.get("name", ""), rule.get("item_code", ""),
                VERDICT_NOT_FOUND,
                detail="样本非表格日志，无法进行要素列检查，请人工核实记录内容",
                advice=rule.get("advice", ""))
        required = rule.get("required", [])
        hit, miss = [], []
        for elem in required:
            aliases = _LOG_COLUMN_ALIAS.get(elem, {elem})
            if any(col in aliases for col in columns):
                hit.append(elem)
            else:
                miss.append(elem)
        if not miss:
            verdict = VERDICT_PASS
            detail = f"日志要素齐全：{ '、'.join(hit) }"
        elif hit:
            verdict = VERDICT_PARTIAL
            detail = f"已包含要素：{ '、'.join(hit) }；缺失要素：{ '、'.join(miss) }"
        else:
            verdict = VERDICT_PARTIAL
            detail = f"未识别出评估要素列（表头：{ '、'.join(list(columns)[:8]) }），请人工核对"
        return CheckFinding(rule.get("id", "?"), rule.get("name", ""),
                            rule.get("item_code", ""), verdict, detail=detail,
                            advice=rule.get("advice", ""))

    if kind == "has_rows":
        rows = facts.get("rows") or 0
        min_rows = int(rule.get("min_rows", 1))
        if rows >= min_rows:
            verdict = VERDICT_PASS
            detail = f"样本包含 {rows} 条审计记录，审计日志在持续产生"
        else:
            verdict = VERDICT_PARTIAL
            detail = "样本中未发现结构化审计记录，请人工核实审计开启情况"
        return CheckFinding(rule.get("id", "?"), rule.get("name", ""),
                            rule.get("item_code", ""), verdict, detail=detail,
                            advice=rule.get("advice", ""))

    if kind == "failure_events":
        count = facts.get("failure_events") or 0
        if count > 0:
            verdict = VERDICT_PASS
            detail = f"样本中发现 {count} 处登录失败/鉴权失败记录，异常行为已被审计捕获"
        else:
            verdict = VERDICT_PARTIAL
            detail = "样本中未发现登录失败类记录，请人工核实监控告警能力（样本范围有限时不代表缺失）"
        return CheckFinding(rule.get("id", "?"), rule.get("name", ""),
                            rule.get("item_code", ""), verdict, detail=detail,
                            advice=rule.get("advice", ""))

    return CheckFinding(rule.get("id", "?"), rule.get("name", ""),
                        rule.get("item_code", ""), VERDICT_ERROR,
                        detail=f"未知日志核查类型：{kind}")


_EVALUATORS = {
    "kv": _eval_kv_rule,
    "contains": _eval_contains_rule,
    "table_rows": _eval_table_rows_rule,
    "sql": _eval_sql_rule,
    "log": _eval_log_rule,
}


def _rule_applicable(rule_set: Dict[str, Any], text_head: str, file_ext: str) -> bool:
    """规则集适用性判断：扩展名白名单 + 内容特征嗅探。"""
    ext_ok = True
    patterns = rule_set.get("file_patterns")
    if patterns:
        ext_ok = any(file_ext == p.lower() or file_ext.lstrip(".") == p.lower().lstrip(".")
                     for p in patterns)
    if not ext_ok:
        return False
    content_patterns = rule_set.get("content_patterns") or []
    if not content_patterns:
        return True
    return any(re.search(p, text_head, re.IGNORECASE) for p in content_patterns)


# ---------------------------------------------------------------------------
# 引擎入口
# ---------------------------------------------------------------------------

def run_check(file_path: str, rule_sets: Optional[List[Dict[str, Any]]] = None) -> TechCheckResult:
    """对单个取证文件执行技术核查。

    Args:
        file_path: 取证文件路径（原始明文文件）
        rule_sets: 规则集列表；不传则自动加载 rules 目录

    Returns:
        TechCheckResult；任何异常均降级为 error 级 finding，不抛出。
    """
    result = TechCheckResult(file_name=os.path.basename(file_path))
    try:
        result.file_hash = _sha256_file(file_path)
    except Exception as e:
        result.file_error = f"文件读取失败：{e}"
        result.findings.append(CheckFinding(
            "FILE-ERR", "文件读取", "", VERDICT_ERROR,
            detail=result.file_error, advice="请确认文件未被占用或损坏后重试",
        ))
        return result

    try:
        size = os.path.getsize(file_path)
        if size > MAX_PARSE_BYTES:
            result.file_error = f"文件超过解析上限（{MAX_PARSE_BYTES // (1024 * 1024)}MB）"
            result.findings.append(CheckFinding(
                "FILE-BIG", "文件超限", "", VERDICT_ERROR,
                detail=result.file_error, advice="请拆分或压缩取证文件后再导入",
            ))
            return result
        with open(file_path, "rb") as fh:
            raw = fh.read()
        text = _read_text_loose(raw)
    except Exception as e:
        result.file_error = f"文件解析失败：{e}"
        result.findings.append(CheckFinding(
            "FILE-ERR", "文件解析", "", VERDICT_ERROR,
            detail=result.file_error, advice="请确认文件编码与完整性",
        ))
        return result

    if rule_sets is None:
        rule_sets = load_rule_sets()
    if not rule_sets:
        result.findings.append(CheckFinding(
            "RULES-MISSING", "规则库", "", VERDICT_ERROR,
            detail="未找到可用的规则库（rules 目录为空或不可读）",
            advice="请检查安装目录 rules 文件夹",
        ))
        return result

    file_ext = os.path.splitext(result.file_name)[1].lower()
    text_head = text[:65536]
    versions = []
    check_types = []

    for rs in rule_sets:
        if not _rule_applicable(rs, text_head, file_ext):
            continue
        parser_type = rs.get("parser_type")
        parser = _PARSERS.get(parser_type)
        if parser is None:
            continue
        try:
            facts = parser(text)
        except Exception as e:
            result.findings.append(CheckFinding(
                f"{rs.get('rule_set', '?')}-PARSE", "解析降级", "", VERDICT_ERROR,
                detail=f"规则集 {rs.get('rule_set')} 解析失败：{e}",
                advice="该文件将转入人工核查",
            ))
            continue

        result.rule_set_names.append(rs.get("rule_set", ""))
        versions.append(str(rs.get("version", "")))
        check_types.append(rs.get("check_type", "unknown"))

        for rule in rs.get("rules", []):
            evaluator = _EVALUATORS.get(rule.get("type", ""))
            if evaluator is None:
                continue
            try:
                result.findings.append(evaluator(rule, facts))
            except Exception as e:
                result.findings.append(CheckFinding(
                    rule.get("id", "?"), rule.get("name", ""), rule.get("item_code", ""),
                    VERDICT_ERROR, detail=f"规则评估异常：{e}",
                    advice="请人工核查该配置项",
                ))

    result.rule_set_version = ";".join(dict.fromkeys(v for v in versions if v)) or "unknown"
    result.check_type = ";".join(dict.fromkeys(t for t in check_types if t)) or "unknown"

    if not result.rule_set_names and not result.findings:
        result.findings.append(CheckFinding(
            "UNKNOWN-FILE", "文件识别", "", VERDICT_NOT_FOUND,
            detail="未识别出与该文件匹配的核查规则集",
            advice="请确认导入的是受支持的取证文件（数据库配置、密码策略导出、账号清单等）",
        ))
    return result


def serialize_result(result: TechCheckResult) -> Dict[str, Any]:
    """将核查结果序列化为可入库的 JSON 兼容字典（三层：汇总 / 题项 / 明细）。"""
    return {
        "check_type": result.check_type,
        "file_name": result.file_name,
        "file_hash": result.file_hash,
        "rule_set_names": result.rule_set_names,
        "rule_set_version": result.rule_set_version,
        "summary": result.summary(),
        "item_verdicts": result.item_verdicts(),
        "findings": [f.to_dict() for f in result.findings],
        "file_error": result.file_error,
    }
