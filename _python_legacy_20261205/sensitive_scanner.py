# -*- coding: utf-8 -*-
"""
敏感数据离线发现扫描器（层次 A P2 · A5）

定位：对评估员现场拷贝的数据样本（CSV / SQL dump / TXT / XLSX）做正则 + 校验位识别，
输出命中统计与脱敏样例，作为数据分类分级台账核验与脱敏落实评估的客观佐证。

设计约束（与《层次A技术核查可行性分析》一致）：
- 零 PyQt 依赖、仅标准库 + openpyxl（已在安装包内）
- 流式分块读取：大文件不全量载入内存；原始数据永不落库，仅落脱敏样例
- 命中即"部分符合"（转人工评估），不自动判"不符合"——避免误导评估结论
- 误报控制：身份证 GB 11643 加权校验、银行卡 Luhn 校验、数字边界断言
"""

import hashlib
import io
import json
import os
import re
from typing import Any, Dict, List, Optional

from tech_check_engine import (
    CheckFinding, TechCheckResult, VERDICT_PARTIAL, VERDICT_NOT_FOUND,
    VERDICT_ERROR, _read_text_loose, get_rules_dir,
)
from cert_inspector import run_check_tls

#: 单文件扫描大小上限（超过则提示拆分；区别于核查引擎的 20MB，数据样本允许更大）
MAX_SCAN_BYTES = 200 * 1024 * 1024

#: 分块读取大小
CHUNK_SIZE = 1024 * 1024

#: 脱敏样例展示上限
MAX_SAMPLES = 3

#: 扫描超限提示的行号采样间隔（超时记录前 N 个命中行号）
MAX_LINE_MARKS = 200


class _ScanCancelled(Exception):
    """协作式取消信号（整改 R3：扫描线程在分块边界检查并抛出）"""


# ---------------------------------------------------------------------------
# 内置识别模式（可被 rules/sensitive_patterns.json 增量覆盖/扩展）
# ---------------------------------------------------------------------------

_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
_ID_CHECK_CODES = "10X98765432"


def _validate_idcard(num: str) -> bool:
    """GB 11643-1999 身份证校验位验证（18 位）。"""
    if len(num) != 18 or not num[:17].isdigit():
        return False
    total = sum(int(c) * w for c, w in zip(num[:17], _ID_WEIGHTS))
    return _ID_CHECK_CODES[total % 11] == num[17].upper()


def _luhn_valid(num: str) -> bool:
    """Luhn 算法（银行卡号校验位）。"""
    if not num.isdigit():
        return False
    total, alt = 0, False
    for ch in reversed(num):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _default_patterns() -> List[Dict[str, Any]]:
    """内置敏感数据模式（enable 默认关闭的项仅供规则文件开启）。"""
    return [
        {
            "id": "SENS-IDCARD",
            "name": "居民身份证号",
            "item_code": "3-4-1-003",
            "pattern": r"(?<!\d)\d{17}[\dXx](?!\d)",
            "validator": "idcard",
            "masked_prefix": 6,
            "masked_suffix": 4,
            "enable": True,
        },
        {
            "id": "SENS-MOBILE",
            "name": "手机号码",
            "item_code": "3-4-1-003",
            "pattern": r"(?<!\d)1[3-9]\d{9}(?!\d)",
            "validator": None,
            "masked_prefix": 3,
            "masked_suffix": 4,
            "context_keywords": ["手机", "电话", "mobile", "tel", "phone", "联系"],
            "enable": True,
        },
        {
            "id": "SENS-BANKCARD",
            "name": "银行卡号（疑似）",
            "item_code": "3-5-1-002",
            "pattern": r"(?<!\d)\d{13,19}(?!\d)",
            "validator": "luhn",
            "masked_prefix": 0,
            "masked_suffix": 4,
            "enable": True,
        },
        # ---- D20 高价值模式扩展（凭证/密钥/连接串）----
        {
            "id": "SENS-PRIVKEY",
            "name": "私钥块（PEM）",
            "item_code": "3-4-1-003",
            "pattern": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
            "masked_prefix": 0,
            "masked_suffix": 0,
            "enable": True,
        },
        {
            "id": "SENS-AWS-AK",
            "name": "云访问密钥（AWS AKIA）",
            "item_code": "3-4-1-003",
            "pattern": r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])",
            "masked_prefix": 4,
            "masked_suffix": 4,
            "enable": True,
        },
        {
            "id": "SENS-ALIYUN-AK",
            "name": "云访问密钥（阿里云 LTAI）",
            "item_code": "3-4-1-003",
            "pattern": r"(?<![A-Za-z0-9])LTAI[A-Za-z0-9]{10,22}(?![A-Za-z0-9])",
            "masked_prefix": 4,
            "masked_suffix": 4,
            "enable": True,
        },
        {
            "id": "SENS-JWT",
            "name": "JWT 令牌",
            "item_code": "3-4-1-003",
            "pattern": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            "masked_prefix": 0,
            "masked_suffix": 10,
            "enable": True,
        },
        {
            "id": "SENS-CONNSTR",
            "name": "连接串中的明文口令",
            "item_code": "3-4-1-003",
            "pattern": r"(?i)(?:password|pwd)\s*[=:]\s*['\"]?[^\s'\";]{6,}",
            "masked_prefix": 0,
            "masked_suffix": 4,
            "enable": True,
        },
        # ---- G 防勒索特征（2-2-1-006）：勒索说明/暗号化标记 ----
        {
            "id": "SENS-RANSOM-NOTE",
            "name": "勒索软件说明标记",
            "item_code": "2-2-1-006",
            "pattern": r"(?i)(?:your (?:important )?files (?:have been|are) encrypted|files have been encrypted|READ[ _]?ME[ _]?FOR[ _]?DECRYPT|HOW[ _]TO[ _]RESTORE[ _]FILES|bitcoin address|decryption key you need)",
            "masked_prefix": 0,
            "masked_suffix": 0,
            "enable": True,
        },
        {
            "id": "SENS-INTERNAL-IP",
            "name": "内网 IP 地址",
            "item_code": "3-4-1-003",
            "pattern": r"(?<!\d)(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}(?!\d)",
            "masked_prefix": 8,
            "masked_suffix": 3,
            "enable": False,  # 内网样本中普遍存在，默认关闭；可在 rules/sensitive_patterns.json 开启
        },
    ]


def load_sensitive_patterns(rules_dir: str = None) -> List[Dict[str, Any]]:
    """加载敏感数据识别模式：内置模式 + rules/sensitive_patterns.json 增量。

    JSON 文件中同 id 的模式覆盖内置定义；新增 id 直接追加。
    """
    patterns = {p["id"]: p for p in _default_patterns()}
    rule_dir = rules_dir or get_rules_dir()
    path = os.path.join(rule_dir, "sensitive_patterns.json")
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            for p in data.get("patterns", []):
                if isinstance(p, dict) and p.get("id") and p.get("pattern"):
                    base = patterns.get(p["id"], {})
                    merged = {**base, **p}
                    patterns[p["id"]] = merged
        except Exception:
            pass  # 模式文件损坏时退回内置模式，不影响扫描可用性
    return [p for p in patterns.values() if p.get("enable", True)]


# ---------------------------------------------------------------------------
# 脱敏与统计
# ---------------------------------------------------------------------------

def _mask(sample: str, prefix: int, suffix: int) -> str:
    if len(sample) <= prefix + suffix:
        return "*" * len(sample)
    return sample[:prefix] + "*" * (len(sample) - prefix - suffix) + sample[len(sample) - suffix:]


# ---------------------------------------------------------------------------
# 扫描器
# ---------------------------------------------------------------------------

class _PatternScanner:
    """单模式扫描状态：预编译正则 + 命中统计 + 上下文置信（整改 D21）。"""

    def __init__(self, spec: Dict[str, Any]):
        self.spec = spec
        self.regex = re.compile(spec["pattern"])
        self.validator = spec.get("validator")
        self.hits = 0
        self.samples: List[str] = []
        self.first_line: Optional[int] = None
        self.last_line: Optional[int] = None
        self.errors = 0
        # D21 上下文验证：context_keywords 命中则强置信；
        # context_required=True 时无上下文直接过滤，否则仅标注低置信
        self.context_keywords: List[str] = spec.get("context_keywords") or []
        self.context_required = bool(spec.get("context_required"))
        self.weak_hits = 0
        self.context_skipped = 0

    def feed(self, text: str, base_line: int):
        in_context = bool(self.context_keywords) and any(
            kw.lower() in text.lower() for kw in self.context_keywords)
        for m in self.regex.finditer(text):
            raw = m.group(0)
            try:
                if self.validator == "idcard" and not _validate_idcard(raw):
                    continue
                if self.validator == "luhn" and not _luhn_valid(raw):
                    continue
            except Exception:
                self.errors += 1
                continue
            if self.context_keywords and not in_context:
                if self.context_required:
                    self.context_skipped += 1
                    continue
                self.weak_hits += 1
            self.hits += 1
            if self.first_line is None:
                self.first_line = base_line
            self.last_line = base_line
            if len(self.samples) < MAX_SAMPLES:
                self.samples.append(_mask(
                    raw,
                    int(self.spec.get("masked_prefix", 0)),
                    int(self.spec.get("masked_suffix", 0)),
                ))

    def to_finding(self) -> CheckFinding:
        spec = self.spec
        if self.hits == 0:
            return CheckFinding(
                spec["id"], spec["name"], spec.get("item_code", ""),
                VERDICT_NOT_FOUND, detail="未发现该类敏感数据",
            )
        loc = ""
        if self.first_line is not None:
            loc = (f"首处行号 {self.first_line}"
                   + (f"，末处行号 {self.last_line}" if self.last_line != self.first_line else ""))
        detail = (
            f"发现 {self.hits} 处明文{spec['name']}（{loc or '行号未记录'}）；"
            f"脱敏样例：{ '、'.join(self.samples) if self.samples else '-' }"
        )
        # D21：上下文置信标注（弱命中不计过滤，供人工甄别）
        if getattr(self, "context_keywords", None) and self.weak_hits > 0:
            detail += (f"；其中 {self.weak_hits} 处未检出上下文字段"
                       f"（{','.join(self.context_keywords)}），低置信供人工甄别")
        return CheckFinding(
            spec["id"], spec["name"], spec.get("item_code", ""),
            VERDICT_PARTIAL, detail=detail,
            advice=(
                "发现明文敏感数据为客观数据事实，不直接等同于违规：请结合数据分级结论人工评估——"
                "①样本数据是否已按分级要求脱敏/加密存储；②是否在授权采集与使用范围内；"
                "③是否存在未授权导出与外传途径。"
            ),
        )


def scan_file(file_path: str, patterns: Optional[List[Dict[str, Any]]] = None,
              cancel_check=None) -> TechCheckResult:
    """对数据样本执行敏感数据流式扫描。

    Args:
        file_path: 样本文件路径
        patterns: 识别模式列表；不传则自动加载
        cancel_check: 可选取消回调（整改 R3），在每个分块/行边界检查；
                      返回 True 时抛出 _ScanCancelled

    Returns:
        TechCheckResult（check_type='sensitive_data'）；异常降级不抛出。
    """
    result = TechCheckResult(
        check_type="sensitive_data",
        file_name=os.path.basename(file_path),
    )
    try:
        # 整改 R14：分块计算哈希，避免大文件全量载入内存
        _h = hashlib.sha256()
        with open(file_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                _h.update(chunk)
        result.file_hash = _h.hexdigest()
    except Exception as e:
        result.file_error = f"文件读取失败：{e}"
        result.findings.append(CheckFinding(
            "FILE-ERR", "文件读取", "", VERDICT_ERROR,
            detail=result.file_error, advice="请确认文件未被占用或损坏后重试"))
        return result

    size = os.path.getsize(file_path)
    if size > MAX_SCAN_BYTES:
        result.file_error = f"文件超过扫描上限（{MAX_SCAN_BYTES // (1024 * 1024)}MB）"
        result.findings.append(CheckFinding(
            "FILE-BIG", "文件超限", "", VERDICT_ERROR,
            detail=result.file_error, advice="请拆分样本后分批扫描"))
        return result

    if patterns is None:
        patterns = load_sensitive_patterns()
    # 整改 R13：用户可编辑规则的正则编译失败时跳过该模式并记录，不中断扫描
    scanners = []
    skipped_patterns = []
    for _spec in patterns:
        try:
            scanners.append(_PatternScanner(_spec))
        except re.error as e:
            skipped_patterns.append(f"{_spec.get('id', '?')}（{e}）")
    if skipped_patterns:
        result.findings.append(CheckFinding(
            "PATTERN-ERR", "识别规则", "", VERDICT_ERROR,
            detail=f"{len(skipped_patterns)} 条规则正则无效已跳过："
                   + "；".join(skipped_patterns[:5]),
            advice="请检查 rules/sensitive_patterns.json 中对应 pattern 是否合法"))
    if not scanners:
        result.findings.append(CheckFinding(
            "PATTERNS-MISSING", "识别模式", "", VERDICT_ERROR,
            detail="无可用识别模式", advice="请检查 rules/sensitive_patterns.json"))
        return result

    ext = os.path.splitext(result.file_name)[1].lower()
    try:
        if ext in (".xlsx", ".xlsm"):
            _scan_xlsx(file_path, scanners, cancel_check=cancel_check)
        elif ext == ".docx":
            _scan_docx(file_path, scanners)
        elif ext == ".zip":
            _scan_zip(file_path, scanners, cancel_check=cancel_check)
        else:
            _scan_text_stream(file_path, scanners, cancel_check=cancel_check)
    except _ScanCancelled:
        result.file_error = "扫描已取消"
        result.findings.append(CheckFinding(
            "SCAN-CANCEL", "扫描取消", "", VERDICT_ERROR,
            detail="扫描被用户取消，结果不完整",
            advice="如需完整结果请重新执行扫描"))
    except Exception as e:
        result.file_error = f"扫描异常：{e}"
        result.findings.append(CheckFinding(
            "SCAN-ERR", "扫描降级", "", VERDICT_ERROR,
            detail=result.file_error, advice="该文件转入人工核查"))

    for s in scanners:
        result.findings.append(s.to_finding())
    return result


def _scan_text_stream(file_path: str, scanners: List[_PatternScanner], cancel_check=None):
    """文本类样本流式扫描（CSV / SQL dump / TXT / LOG）。"""
    with open(file_path, "rb") as fh:
        _scan_text_fp(fh, scanners, cancel_check)


def _scan_text_fp(fh, scanners: List[_PatternScanner], cancel_check=None):
    """文本流扫描内核（供文件与 ZIP 成员共用，整改 D22）"""
    line_no = 0
    tail = b""
    while True:
        if cancel_check is not None and cancel_check():
            raise _ScanCancelled()
        chunk = fh.read(CHUNK_SIZE)
        if not chunk:
            break
        # 按行切块：保留半行到下一块，行号连续计数
        chunk = tail + chunk
        lines = chunk.split(b"\n")
        tail = lines.pop()  # 最后一段可能是不完整行
        for raw_line in lines:
            line_no += 1
            text_line = _read_text_loose(raw_line + b"\n")
            for s in scanners:
                s.feed(text_line, line_no)
    if tail:
        line_no += 1
        text_line = _read_text_loose(tail)
        for s in scanners:
            s.feed(text_line, line_no)


def _scan_docx(file_path: str, scanners: List[_PatternScanner]):
    """D22：Word 样本扫描（python-docx 逐段落/逐单元格，仅标准库外既有依赖）"""
    from docx import Document
    doc = Document(file_path)
    line_no = 0
    for para in doc.paragraphs:
        line_no += 1
        if para.text:
            for s in scanners:
                s.feed(para.text, line_no)
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                line_no += 1
                if cell.text:
                    for s in scanners:
                        s.feed(cell.text, line_no)


def _scan_zip(file_path: str, scanners: List[_PatternScanner], cancel_check=None):
    """D22：ZIP 容器扫描（文本成员流式读取；压缩比炸弹防护）"""
    import zipfile
    text_exts = (".txt", ".csv", ".sql", ".json", ".log", ".xml",
                 ".html", ".md", ".ini", ".conf", ".cfg", ".yaml", ".yml")
    with zipfile.ZipFile(file_path) as zf:
        for info in zf.infolist():
            if cancel_check is not None and cancel_check():
                raise _ScanCancelled()
            if info.is_dir():
                continue
            if info.file_size > 20 * 1024 * 1024:
                continue  # 超大成员跳过
            if info.compress_size and info.file_size / max(info.compress_size, 1) > 100:
                continue  # 压缩比异常（炸弹特征）跳过
            ext = os.path.splitext(info.filename)[1].lower()
            if ext not in text_exts:
                continue
            with zf.open(info) as fh:
                _scan_text_fp(fh, scanners, cancel_check)


def _scan_xlsx(file_path: str, scanners: List[_PatternScanner], cancel_check=None):
    """Excel 样本扫描（openpyxl 只读模式逐行迭代，避免全量载入）。"""
    from openpyxl import load_workbook

    wb = load_workbook(file_path, read_only=True, data_only=True)
    try:
        line_no = 0
        for ws in wb.worksheets:
            for row in ws.iter_rows(values_only=True):
                if cancel_check is not None and cancel_check():
                    raise _ScanCancelled()
                line_no += 1
                cell_text = "\t".join(
                    str(c) for c in row if c is not None)
                if cell_text:
                    for s in scanners:
                        s.feed(cell_text, line_no)
    finally:
        wb.close()


# ---------------------------------------------------------------------------
# 分流入口：先跑核查规则，未命中规则集时兜底敏感扫描（供 UI 线程调用）
# ---------------------------------------------------------------------------

def run_check_with_fallback(file_path: str, cancel_check=None) -> TechCheckResult:
    """统一核查入口（三级分流）：规则核查 → TLS/证书检测 → 敏感数据扫描。

    cancel_check: 可选取消回调（整改 R3），透传给敏感数据扫描。

    分流规则：
    1. 规则集命中（含 TLS 配置规则）或文件级异常 → 直接返回规则核查结果
    2. 证书类扩展名（.pem/.crt/.cer/.der）→ cert_inspector 检测
    3. 数据/文本类扩展名：内容含 TLS 材料特征 → cert_inspector；
       否则 → 敏感数据扫描（命中才采用）
    """
    from tech_check_engine import run_check

    result = run_check(file_path)
    if result.rule_set_names or result.file_error:
        return result

    ext = os.path.splitext(os.path.basename(file_path))[1].lower()

    # 证书类扩展名：直接交 TLS 检测
    if ext in (".pem", ".crt", ".cer", ".der"):
        return run_check_tls(file_path)

    if ext in (".csv", ".tsv", ".sql", ".txt", ".log", ".xlsx", ".xlsm"):
        # TLS 材料内容嗅探（握手记录 / x509 -text / PEM 文本）
        try:
            with open(file_path, "rb") as fh:
                head = fh.read(65536)
            head_text = head.decode("utf-8", errors="ignore")
        except Exception:
            head_text = ""
        tls_feature = (
            "BEGIN CERTIFICATE" in head_text
            or re.search(r"Cipher\s*:\s*\S+", head_text)
            or "Cipher is" in head_text
            or re.search(r"Signature Algorithm:\s*\S+", head_text)
            or re.search(r"Public-Key:\s*\(\d+\s*bit\)", head_text)
        )
        if tls_feature:
            tls_result = run_check_tls(file_path)
            unknown = any(f.rule_id == "UNKNOWN-TLS" for f in tls_result.findings)
            if not unknown:
                return tls_result

        scan = scan_file(file_path, cancel_check=cancel_check)
        if scan.file_error == "扫描已取消":
            return scan
        has_hits = any(f.verdict == VERDICT_PARTIAL for f in scan.findings)
        if has_hits:
            return scan
    return result
