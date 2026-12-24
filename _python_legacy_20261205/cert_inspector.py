# -*- coding: utf-8 -*-
"""
加密与证书检测器（层次 A P2 · A3 零依赖方案）

覆盖三类取证输入（均为评估员现场导出的文本/证书文件，不发起网络连接）：
1. X.509 证书文件（PEM / DER）—— DER 简版 ASN.1 TLV 解析，
   提取有效期、签名算法、公钥类型与强度（RSA 模长 / EC 曲线）
2. TLS 握手记录文本（openssl s_client 输出）—— 协议版本与加密套件
3. x509 -text 导出文本 —— 同 1 的字段（无法解析 DER 时的替代取证形态）

判定项（挂接题项 3-6-1-002 安全传输协议 / 3-1-1-001 网络边界）：
- 证书过期 / 30 天内到期；MD5/SHA1 弱签名；RSA<2048 / EC<256 弱密钥
- SSLv3 / TLSv1.0 / TLSv1.1 弱协议；RC4/DES/3DES/MD5/NULL/EXPORT 弱套件

设计约束：
- 零 PyQt、零第三方依赖（不引入 cryptography wheel，ASN.1 手工 TLV 解析）
- 解析失败降级：任何异常转为 error 级 finding 或交回上级 pipeline，不抛出
- 判定为草稿：须评估员人工复核确认后方可作为评估依据
"""

import os
import re
from datetime import date, datetime
from typing import Any, Dict, List, Optional, Tuple

from tech_check_engine import (
    CheckFinding, TechCheckResult,
    VERDICT_PASS, VERDICT_PARTIAL, VERDICT_FAIL, VERDICT_ERROR, VERDICT_NOT_FOUND,
)

#: 弱签名算法关键词（小写）
_WEAK_SIG_KEYWORDS = ("md5", "sha1", "dsa")
#: 弱协议版本（协商到即不符合）
_WEAK_PROTOCOLS = ("sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1")
#: 弱套件关键词
_WEAK_CIPHER_KEYWORDS = ("rc4", "3des", "des-cbc", "_des_", "md5", "null", "exp", "anon", "psk")
#: 强套件关键词
_STRONG_CIPHER_KEYWORDS = ("gcm", "chacha20", "poly1305")

#: RSA 公钥最低安全位长
_MIN_RSA_BITS = 2048
#: EC 公钥最低安全位长
_MIN_EC_BITS = 256
#: 证书到期预警天数
_EXPIRY_WARN_DAYS = 30

#: 常见曲线 OID → 位长
_EC_CURVE_BITS = {
    "1.2.840.10045.3.1.7": 256,    # prime256v1 / secp256r1
    "1.3.132.0.10": 256,           # secp256k1
    "1.3.132.0.34": 384,           # secp384r1
    "1.3.132.0.35": 521,           # secp521r1
    "1.3.101.110": 253,            # X25519（非签名用，展示）
    "1.3.101.112": 253,            # Ed25519
    "1.2.156.10197.1.301": 256,    # SM2 椭圆曲线（国密 E：3-1/3-2-1-004）
}

#: 签名算法 OID → 名称
_SIG_ALG_NAMES = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.156.10197.1.501": "SM2-with-SM3（国密）",
    "1.2.156.10197.1.504": "SM2-with-SM3（国密，GB/T 35276）",
}

#: 月份名 → 数字（x509 -text 日期格式，避免 locale 依赖）
_MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
           "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}


# ---------------------------------------------------------------------------
# ASN.1 TLV 简版解析（DER）
# ---------------------------------------------------------------------------

def _read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    """读取单个 TLV。返回 (tag, content, next_offset)；解析失败抛 ValueError。"""
    if offset + 2 > len(data):
        raise ValueError("DER 数据越界")
    tag = data[offset]
    first = data[offset + 1]
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or offset + 2 + n > len(data):
            raise ValueError("非法的 DER 长度字段")
        length = int.from_bytes(data[offset + 2:offset + 2 + n], "big")
        content_start = offset + 2 + n
    else:
        length = first
        content_start = offset + 2
    if content_start + length > len(data):
        raise ValueError("DER 内容越界")
    return tag, data[content_start:content_start + length], content_start + length


def _iter_children(content: bytes):
    """遍历 constructed 内容中的直接子元素。"""
    offset = 0
    while offset < len(content):
        tag, child_content, next_offset = _read_tlv(content, offset)
        yield tag, child_content
        offset = next_offset


def _parse_oid(content: bytes) -> str:
    """OID 内容字节 → 点分十进制字符串。"""
    if not content:
        raise ValueError("空 OID")
    first = content[0]
    parts = [str((first // 40) if first < 80 else 2), str((first % 40) if first < 80 else first - 80)]
    val = 0
    for b in content[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def _parse_asn1_time(tag: int, raw: bytes) -> Optional[date]:
    """UTCTime(0x17) / GeneralizedTime(0x18) → date。"""
    try:
        text = raw.decode("ascii", errors="ignore").strip()
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            yy = int(text[:2])
            year = 1900 + yy if yy >= 50 else 2000 + yy
            return date(year, int(text[2:4]), int(text[4:6]))
        if tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
            return date(int(text[:4]), int(text[4:6]), int(text[6:8]))
    except (ValueError, IndexError):
        return None
    return None


# ---------------------------------------------------------------------------
# X.509 DER 解析（特征定位，不依赖严格位置索引）
# ---------------------------------------------------------------------------

def _parse_certificate_der(der: bytes) -> Dict[str, Any]:
    """解析单张 X.509 证书 DER，提取判定所需字段。"""
    tag, cert_content, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("不是 ASN.1 SEQUENCE（不是 X.509 证书）")
    tbs_children = list(_iter_children(cert_content))
    if not tbs_children or tbs_children[0][0] != 0x30:
        raise ValueError("缺少 tbsCertificate")
    tbs_content = tbs_children[0][1]

    info: Dict[str, Any] = {"not_before": None, "not_after": None,
                            "sig_alg": "", "key_type": "", "key_bits": None,
                            "subject_cn": ""}

    children = list(_iter_children(tbs_content))
    prev_child_tags = []
    for tag, content in children:
        if tag != 0x30:
            prev_child_tags.append(tag)
            continue
        sub = list(_iter_children(content))
        sub_tags = [t for t, _ in sub]
        # validity：直接子元素恰好是两个时间类型
        if len(sub) == 2 and all(t in (0x17, 0x18) for t in sub_tags):
            info["not_before"] = _parse_asn1_time(sub[0][0], sub[0][1])
            info["not_after"] = _parse_asn1_time(sub[1][0], sub[1][1])
            prev_child_tags.append(tag)
            continue
        # signatureAlgorithm：AlgorithmIdentifier（首个子元素为 OID），且位于 serial 之后
        if sub and sub[0][0] == 0x06 and not info["sig_alg"] and 0x02 in prev_child_tags:
            info["sig_alg"] = _parse_oid(sub[0][1])
            prev_child_tags.append(tag)
            continue
        # subjectPublicKeyInfo：SEQ{ SEQ(算法标识), BIT STRING(公钥) }
        if sub and sub[0][0] == 0x30 and 0x03 in sub_tags:
            alg_children = list(_iter_children(sub[0][1]))
            key_alg_oid = _parse_oid(alg_children[0][1])
            params = alg_children[1][1] if len(alg_children) > 1 else b""
            bitstring = next((c for t, c in sub if t == 0x03), None)
            info["key_type"], info["key_bits"], info["key_curve"] = \
                _parse_public_key(key_alg_oid, params, bitstring)
            prev_child_tags.append(tag)
            continue
        prev_child_tags.append(tag)

    # subject CN（可选，展示用）
    for tag, content in children:
        if tag == 0x30:
            try:
                for rdn_tag, rdn_content in _iter_children(content):
                    for nv_tag, nv_content in _iter_children(rdn_content):
                        parts = list(_iter_children(nv_content))
                        if len(parts) == 2 and parts[0][0] == 0x06 \
                                and _parse_oid(parts[0][1]) == "2.5.4.3":
                            info["subject_cn"] = parts[1][1].decode("utf-8", errors="ignore")
                            break
            except Exception:
                continue
            if info["subject_cn"]:
                break
    return info


def _parse_public_key(alg_oid: str, params: bytes, bitstring: Optional[bytes]) -> Tuple[str, Optional[int], str]:
    """解析 SubjectPublicKeyInfo → (类型, 位长, 曲线名)。"""
    if alg_oid == "1.2.840.113549.1.1.1":  # rsaEncryption
        if bitstring and len(bitstring) > 1:
            try:
                _, seq_content, _ = _read_tlv(bitstring, 1)  # 跳过 unused-bits 字节
                ints = list(_iter_children(seq_content))
                if ints:
                    modulus = ints[0][1]
                    stripped = modulus.lstrip(b"\x00") or modulus
                    bits = len(stripped) * 8
                    return "RSA", bits, ""
            except Exception:
                return "RSA", None, ""
        return "RSA", None, ""
    if alg_oid == "1.2.156.10197.1.301":  # SM2 曲线公钥（国密）
        return "SM2", 256, "sm2p256v1"
    if alg_oid == "1.2.840.10045.2.1":  # id-ecPublicKey
        try:
            curve_oid = _parse_oid(params) if params else ""
        except Exception:
            curve_oid = ""
        return "EC", _EC_CURVE_BITS.get(curve_oid), curve_oid
    name = _SIG_ALG_NAMES.get(alg_oid, alg_oid)
    return name, None, ""


def _extract_certificates(raw: bytes) -> List[bytes]:
    """从文件字节提取证书 DER 列表（PEM 多证书 / 原生 DER）。"""
    text = raw.decode("latin-1", errors="ignore")
    ders = []
    for m in re.finditer(
            r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",
            text, re.DOTALL):
        import base64
        b64 = re.sub(r"\s+", "", m.group(1))
        try:
            ders.append(base64.b64decode(b64))
        except Exception:
            continue
    if ders:
        return ders
    # 原生 DER：整体即证书
    try:
        _read_tlv(raw, 0)
        return [raw]
    except Exception:
        return []


# ---------------------------------------------------------------------------
# 文本形态解析（握手记录 / x509 -text）
# ---------------------------------------------------------------------------

def parse_handshake_text(text: str) -> Dict[str, Any]:
    """解析 openssl s_client 握手输出 → {protocols, ciphers}。"""
    protocols = re.findall(r"(?:Protocol\s*:\s*|New,\s*)(SSLv[23](?:\.\d)?|TLSv1(?:\.[0-3])?)", text)
    ciphers = re.findall(r"(?:Cipher\s*:\s*|Cipher is\s+)([A-Za-z0-9\-_.]+)", text)
    return {"protocols": [p.lower() for p in protocols], "ciphers": ciphers}


def parse_x509_text(text: str) -> Dict[str, Any]:
    """解析 openssl x509 -noout -text 输出。"""
    info: Dict[str, Any] = {"sig_alg": "", "not_before": None, "not_after": None,
                            "key_type": "", "key_bits": None}
    m = re.search(r"Signature Algorithm:\s*(\S+)", text)
    if m:
        info["sig_alg"] = m.group(1)
    m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", text)
    if m:
        info["key_bits"] = int(m.group(1))
        info["key_type"] = "RSA"
    m = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    if m and "ecPublicKey" in m.group(1):
        info["key_type"] = "EC"
        m2 = re.search(r"ASN1 OID:\s*(\S+)", text)
        if m2:
            info["key_bits"] = _EC_CURVE_BITS.get(m2.group(1))
    for key, label in (("not_before", "Not Before"), ("not_after", "Not After")):
        m = re.search(label + r":\s*([A-Za-z]{3})\s+(\d{1,2})\s+\d{2}:\d{2}:\d{2}\s+(\d{4})", text)
        if m and m.group(1).lower() in _MONTHS:
            info[key] = date(int(m.group(3)), _MONTHS[m.group(1).lower()], int(m.group(2)))
    return info


# ---------------------------------------------------------------------------
# 判定
# ---------------------------------------------------------------------------

def _worst(verdicts: List[str]) -> str:
    order = {VERDICT_PASS: 0, VERDICT_PARTIAL: 1, VERDICT_NOT_FOUND: 2,
             VERDICT_FAIL: 3, VERDICT_ERROR: 4}
    return max(verdicts, key=lambda v: order.get(v, 4))


def _judge_certificate(info: Dict[str, Any], label: str) -> List[CheckFinding]:
    """单证书三项判定：有效期 / 签名算法 / 公钥强度。"""
    findings = []
    today = date.today()
    name = info.get("sig_alg")
    sig_name = _SIG_ALG_NAMES.get(name, name) if name else ""

    # 有效期
    nb, na = info.get("not_before"), info.get("not_after")
    if na:
        days_left = (na - today).days
        if days_left < 0:
            verdict, detail = VERDICT_FAIL, f"{label} 已于 {na} 过期（过期 {abs(days_left)} 天）"
        elif days_left <= _EXPIRY_WARN_DAYS:
            verdict, detail = VERDICT_PARTIAL, f"{label} 将于 {na} 到期（剩余 {days_left} 天），请确认更新计划"
        else:
            verdict, detail = VERDICT_PASS, f"{label} 有效期至 {na}（剩余 {days_left} 天）"
        findings.append(CheckFinding("TLS-CERT-VALIDITY", "证书有效期", "3-6-1-002",
                                     verdict, detail=detail,
                                     advice="证书过期将导致接口/站点无法建立可信加密连接；建议配置自动续期（如 ACME）并纳入有效期监控。"))
    else:
        findings.append(CheckFinding("TLS-CERT-VALIDITY", "证书有效期", "3-6-1-002",
                                     VERDICT_NOT_FOUND, detail=f"{label} 未解析出有效期，请人工核对",
                                     advice="请人工核对证书有效期限。"))

    # 签名算法
    if sig_name:
        weak = any(k in sig_name.lower() for k in _WEAK_SIG_KEYWORDS)
        findings.append(CheckFinding(
            "TLS-CERT-SIGALG", "证书签名算法", "3-6-1-002",
            VERDICT_FAIL if weak else VERDICT_PASS,
            detail=f"{label} 签名算法：{sig_name}" + ("（弱哈希，已不安全）" if weak else ""),
            advice="MD5/SHA1 签名已可被构造碰撞攻击，建议更换为 SHA256 及以上签名算法的证书。" if weak else ""))
    else:
        findings.append(CheckFinding("TLS-CERT-SIGALG", "证书签名算法", "3-6-1-002",
                                     VERDICT_NOT_FOUND, detail=f"{label} 未识别签名算法，请人工核对"))

    # 公钥强度
    key_type, key_bits = info.get("key_type"), info.get("key_bits")
    if key_bits:
        min_bits = _MIN_RSA_BITS if key_type == "RSA" else _MIN_EC_BITS
        if key_bits < min_bits:
            verdict = VERDICT_FAIL
            detail = f"{label} {key_type} 公钥 {key_bits} 位，低于 {min_bits} 位安全基线"
        else:
            verdict = VERDICT_PASS
            detail = f"{label} {key_type} 公钥 {key_bits} 位，满足安全基线"
        findings.append(CheckFinding("TLS-CERT-KEYLEN", "证书公钥强度", "3-6-1-002",
                                     verdict, detail=detail,
                                     advice="建议 RSA≥2048 位（推荐 3072+）或 EC≥256 位（P-256 及以上）。" if verdict == VERDICT_FAIL else ""))
    else:
        findings.append(CheckFinding("TLS-CERT-KEYLEN", "证书公钥强度", "3-6-1-002",
                                     VERDICT_NOT_FOUND,
                                     detail=f"{label} 公钥类型 {key_type or '未知'}，未能解析位长，请人工核对"))
    return findings


def _judge_handshake(protocols: List[str], ciphers: List[str]) -> List[CheckFinding]:
    """握手记录判定：协议版本 + 加密套件。"""
    findings = []
    if protocols:
        weak = [p for p in protocols if p in _WEAK_PROTOCOLS or p in ("tlsv1", "tlsv1.1")]
        negotiated = max(set(protocols)) if not weak else sorted(set(weak))[0]
        if weak:
            verdict = VERDICT_FAIL
            detail = f"检测到弱协议协商：{ '、'.join(sorted(set(weak))) }（当前记录版本：{ '、'.join(sorted(set(protocols))) }）"
        elif any("tlsv1.3" in p for p in protocols):
            verdict = VERDICT_PASS
            detail = f"协商协议版本：{ '、'.join(sorted(set(protocols))) }（含 TLS 1.3）"
        else:
            verdict = VERDICT_PARTIAL
            detail = f"协商协议版本：{ '、'.join(sorted(set(protocols))) }（建议升级启用 TLS 1.3）"
        findings.append(CheckFinding(
            "TLS-PROTOCOL", "传输协议版本", "3-6-1-002", verdict, detail=detail,
            advice="SSLv3/TLS1.0/TLS1.1 存在已知攻击（POODLE 等），建议服务端禁用旧版本协议，仅保留 TLS1.2+（推荐 TLS1.3）。"
            if weak else ""))
    else:
        findings.append(CheckFinding("TLS-PROTOCOL", "传输协议版本", "3-6-1-002",
                                     VERDICT_NOT_FOUND,
                                     detail="握手记录中未识别协议版本，请人工核对",))

    if ciphers:
        joined = " ".join(ciphers).lower()
        weak_hits = [k for k in _WEAK_CIPHER_KEYWORDS if k in joined]
        if weak_hits:
            verdict = VERDICT_FAIL
            detail = f"检测到弱加密套件特征（{ '、'.join(weak_hits) }）：{ '、'.join(ciphers[:5]) }"
        elif any(k in joined for k in _STRONG_CIPHER_KEYWORDS):
            verdict = VERDICT_PASS
            detail = f"加密套件为强算法：{ '、'.join(ciphers[:5]) }"
        else:
            verdict = VERDICT_PARTIAL
            detail = f"加密套件：{ '、'.join(ciphers[:5]) }（未识别到 AEAD 强算法特征，请人工评估）"
        findings.append(CheckFinding("TLS-CIPHER", "加密套件强度", "3-6-1-002", verdict,
                                     detail=detail,
                                     advice="建议套件配置仅保留 AEAD 算法（AES-GCM / CHACHA20-POLY1305），禁用 RC4/3DES/CBC-SHA1/NULL/EXPORT。" if verdict != VERDICT_PASS else ""))
    else:
        findings.append(CheckFinding("TLS-CIPHER", "加密套件强度", "3-6-1-002",
                                     VERDICT_NOT_FOUND,
                                     detail="握手记录中未识别加密套件，请人工核对"))
    return findings


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------

def run_check_tls(file_path: str) -> TechCheckResult:
    """对证书文件 / 握手记录 / x509 文本执行加密与证书检测。

    Returns:
        TechCheckResult（check_type='encryption_tls'）；
        无法识别为 TLS 取证材料时返回带 UNKNOWN-TLS 的结果，由 pipeline 决定是否继续分流。
    """
    result = TechCheckResult(check_type="encryption_tls",
                             file_name=os.path.basename(file_path))
    import hashlib
    try:
        result.file_hash = hashlib.sha256(open(file_path, "rb").read()).hexdigest()
        with open(file_path, "rb") as fh:
            raw = fh.read()
    except Exception as e:
        result.file_error = f"文件读取失败：{e}"
        result.findings.append(CheckFinding("FILE-ERR", "文件读取", "", VERDICT_ERROR,
                                            detail=result.file_error))
        return result

    # 形态 1：证书文件（PEM/DER）
    certs = _extract_certificates(raw)
    if certs:
        parsed = []
        for i, der in enumerate(certs, 1):
            try:
                parsed.append(_parse_certificate_der(der))
            except Exception as e:
                result.findings.append(CheckFinding(
                    "TLS-PARSE", "证书解析", "3-6-1-002", VERDICT_ERROR,
                    detail=f"第 {i} 张证书解析失败：{e}，请人工核对",
                    advice="DER 结构异常或为非证书文件；可用 openssl x509 -text 人工核对。"))
        if parsed:
            # 多证书（证书链）：每项判定取最差，明细列出各证书
            by_rule: Dict[str, List[CheckFinding]] = {}
            for idx, info in enumerate(parsed, 1):
                label = f"证书{idx}" + (f"（CN={info['subject_cn']}）" if info.get("subject_cn") else "")
                for f in _judge_certificate(info, label):
                    by_rule.setdefault(f.rule_id, []).append(f)
            merged: List[CheckFinding] = []
            for rule_id, group in by_rule.items():
                worst = _worst([f.verdict for f in group])
                details = "；".join(dict.fromkeys(f.detail for f in group))
                merged.append(CheckFinding(rule_id, group[0].rule_name, group[0].item_code,
                                           worst, detail=details, advice=group[0].advice))
            result.findings.extend(merged)
            result.rule_set_names = ["x509_certificate"]
            result.rule_set_version = "builtin-1.0.0"
            return result

    # 文本形态
    text = raw.decode("utf-8", errors="ignore")
    hs = parse_handshake_text(text)
    xt = parse_x509_text(text)
    if hs.get("protocols") or hs.get("ciphers"):
        result.findings.extend(_judge_handshake(hs["protocols"], hs["ciphers"]))
        if xt.get("sig_alg") or xt.get("not_after") or xt.get("key_bits"):
            result.findings.extend(_judge_certificate(xt, "握手附带证书"))
        result.rule_set_names = ["tls_handshake"]
        result.rule_set_version = "builtin-1.0.0"
        return result
    if xt.get("sig_alg") or xt.get("not_after") or xt.get("key_bits"):
        result.findings.extend(_judge_certificate(xt, "证书"))
        result.rule_set_names = ["x509_text"]
        result.rule_set_version = "builtin-1.0.0"
        return result

    result.findings.append(CheckFinding(
        "UNKNOWN-TLS", "TLS 取证识别", "3-6-1-002", VERDICT_NOT_FOUND,
        detail="文件不是可识别的证书（PEM/DER）、握手记录或 x509 -text 文本",
        advice="可导出材料参考：openssl s_client -connect host:port 输出；"
               "openssl x509 -in cert.pem -noout -text 输出；证书 PEM 原文件。"))
    return result
