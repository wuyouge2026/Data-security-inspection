# -*- coding: utf-8 -*-
"""规则包签名与安装（E）。

格式（zip）：
    manifest.json   规范 JSON：{format, name, version, created_at, files:{名: sha256}}
    manifest.sig    RSA PKCS#1 v1.5 / SHA-256 签名（base64 文本）
    public.pem      可选：签名公钥（未提供时使用信任锚 rules/rulepack_public.pem）
    <数据文件>      rules 目录允许的文件（sensitive_patterns.json / weak_passwords.txt 等）

安全约束：
    - 只允许写入白名单文件名，拒绝路径穿越/绝对路径/子目录
    - 逐文件 SHA-256 校验，签名覆盖 manifest 原文
    - 安装前备份被覆盖文件，支持一键回滚
"""
import base64
import hashlib
import json
import os
import shutil
import time
import zipfile
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

FORMAT = "dsra-rulepkg"
VERSION = "1.0"
ALLOWED_FILES = {
    "sensitive_patterns.json", "weak_passwords.txt", "threat_windows.json",
    "geoip_cidrs.json", "log_field_maps.json", "probe_paths.json",
    "account_privilege_mysql.json", "account_sql_dump.json",
    "account_windows.json", "baseline_config_mysql.json",
    "baseline_config_windows.json", "log_sample.json", "tls_config.json",
}
TRUST_ANCHOR = "rulepack_public.pem"
STATE_FILE = ".rulepack_state.json"
BACKUP_DIR = ".rulepack_backup"


class RulePackageError(ValueError):
    pass


# ----------------------------------------------------------------------
# 密钥
# ----------------------------------------------------------------------
def generate_keypair(private_path: str, public_path: str, bits: int = 2048
                     ) -> Dict[str, str]:
    key = RSA.generate(bits)
    os.makedirs(os.path.dirname(os.path.abspath(private_path)) or ".", exist_ok=True)
    with open(private_path, "wb") as fh:
        fh.write(key.export_key())
    with open(public_path, "wb") as fh:
        fh.write(key.publickey().export_key())
    return {"private": os.path.abspath(private_path),
            "public": os.path.abspath(public_path)}


def _load_key(path: str, private: bool = False):
    with open(path, "rb") as fh:
        return RSA.import_key(fh.read())


# ----------------------------------------------------------------------
# 打包 / 签名
# ----------------------------------------------------------------------
def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def build_package(name: str, version: str, files: List[str], out_zip: str,
                  private_key_path: str, include_public: bool = True,
                  created_at: str = None) -> str:
    """对 rules 文件签名打包（files 可为文件名或绝对路径，落包用 basename）。"""
    if not files:
        raise RulePackageError("没有可打包的规则文件")
    manifest_files: Dict[str, str] = {}
    resolved: List[Tuple[str, str]] = []
    for src in files:
        base = os.path.basename(src)
        if base not in ALLOWED_FILES:
            raise RulePackageError(f"不允许的规则文件名：{base}")
        if not os.path.isfile(src):
            raise FileNotFoundError(src)
        manifest_files[base] = _sha256_file(src)
        resolved.append((src, base))
    manifest = {
        "format": FORMAT,
        "version": VERSION,
        "name": name,
        "package_version": version,
        "created_at": created_at or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "files": manifest_files,
    }
    manifest_bytes = _canonical(manifest)
    key = _load_key(private_key_path, private=True)
    signature = pkcs1_15.new(key).sign(SHA256.new(manifest_bytes))
    os.makedirs(os.path.dirname(os.path.abspath(out_zip)) or ".", exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", manifest_bytes)
        zf.writestr("manifest.sig",
                    base64.b64encode(signature).decode("ascii"))
        if include_public:
            try:
                zf.writestr("public.pem", key.publickey().export_key())
            except Exception:
                pass
        for src, base in resolved:
            zf.write(src, base)
    return os.path.abspath(out_zip)


# ----------------------------------------------------------------------
# 校验
# ----------------------------------------------------------------------
def _safe_members(zf: zipfile.ZipFile) -> List[str]:
    names = zf.namelist()
    for n in names:
        if n.startswith("/") or "\\" in n or ".." in n.split("/"):
            raise RulePackageError(f"非法包内路径：{n}")
    return names


def verify_package(zip_path: str, public_key_path: str = None) -> Dict[str, Any]:
    """验签 + 逐文件哈希校验，返回 {ok, manifest, errors, public_key}。"""
    result: Dict[str, Any] = {"ok": False, "manifest": {}, "errors": [],
                              "public_key": ""}
    try:
        with zipfile.ZipFile(zip_path) as zf:
            names = _safe_members(zf)
            if "manifest.json" not in names or "manifest.sig" not in names:
                raise RulePackageError("缺少 manifest.json / manifest.sig")
            manifest_bytes = zf.read("manifest.json")
            signature = base64.b64decode(zf.read("manifest.sig").strip())
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            if manifest.get("format") != FORMAT:
                raise RulePackageError("规则包格式标识不匹配")
            pub_bytes = None
            if public_key_path and os.path.isfile(public_key_path):
                with open(public_key_path, "rb") as fh:
                    pub_bytes = fh.read()
                result["public_key"] = public_key_path
            elif "public.pem" in names:
                pub_bytes = zf.read("public.pem")
                result["public_key"] = "包内 public.pem"
            else:
                anchor = os.path.join(
                    os.path.dirname(os.path.abspath(__file__)), "rules",
                    TRUST_ANCHOR)
                if os.path.isfile(anchor):
                    with open(anchor, "rb") as fh:
                        pub_bytes = fh.read()
                    result["public_key"] = anchor
            if not pub_bytes:
                raise RulePackageError("缺少公钥（包内/指定/信任锚均无）")
            try:
                pkcs1_15.new(RSA.import_key(pub_bytes)).verify(
                    SHA256.new(manifest_bytes), signature)
            except (ValueError, TypeError):
                raise RulePackageError("签名校验失败（包被篡改或公钥不匹配）")
            files = manifest.get("files") or {}
            for base, digest in files.items():
                if base not in ALLOWED_FILES:
                    result["errors"].append(f"包内包含未授权文件：{base}")
                    continue
                if base not in names:
                    result["errors"].append(f"缺少文件：{base}")
                    continue
                if base not in names:
                    continue
                actual = hashlib.sha256(zf.read(base)).hexdigest()
                if actual != digest:
                    result["errors"].append(f"文件哈希不匹配：{base}")
            result["manifest"] = manifest
            result["ok"] = not result["errors"]
    except (zipfile.BadZipFile, RulePackageError, ValueError,
            json.JSONDecodeError) as e:
        result["errors"].append(str(e))
    return result


# ----------------------------------------------------------------------
# 安装 / 激活 / 回滚
# ----------------------------------------------------------------------
def _state_path(rules_dir: str) -> str:
    return os.path.join(rules_dir, STATE_FILE)


def _read_state(rules_dir: str) -> Dict[str, Any]:
    path = _state_path(rules_dir)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _write_state(rules_dir: str, state: Dict[str, Any]):
    with open(_state_path(rules_dir), "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False, indent=2)


def install_package(zip_path: str, rules_dir: str,
                    public_key_path: str = None,
                    activate: bool = True) -> Dict[str, Any]:
    """验签通过后安装到 rules 目录（备份被覆盖文件，记录状态）。"""
    report = verify_package(zip_path, public_key_path)
    if not report["ok"]:
        raise RulePackageError("；".join(report["errors"]) or "校验失败")
    manifest = report["manifest"]
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = os.path.join(rules_dir, BACKUP_DIR, ts)
    os.makedirs(backup_dir, exist_ok=True)
    state = _read_state(rules_dir)
    previous = state.get("active") or {}
    existed: Dict[str, bool] = {}
    with zipfile.ZipFile(zip_path) as zf:
        for base in (manifest.get("files") or {}):
            target = os.path.join(rules_dir, base)
            existed[base] = os.path.isfile(target)
            if existed[base]:
                shutil.copy2(target, os.path.join(backup_dir, base))
            with zf.open(base) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
    state["active"] = {
        "name": manifest.get("name"),
        "version": manifest.get("package_version"),
        "format_version": manifest.get("version"),
        "installed_at": ts,
        "activated": bool(activate),
        "files": list(manifest.get("files") or {}),
        "existed": existed,
        "backup_dir": backup_dir,
    }
    state.setdefault("history", []).append(state["active"])
    state["history"] = state["history"][-20:]
    _write_state(rules_dir, state)
    return {"ok": True, "name": manifest.get("name"),
            "version": manifest.get("package_version"),
            "backup_dir": backup_dir,
            "files": list(manifest.get("files") or {}),
            "public_key": report["public_key"],
            "previous": previous or None}


def rollback(rules_dir: str) -> Dict[str, Any]:
    """回滚到安装前状态（恢复备份文件，删除原本不存在的文件）。"""
    state = _read_state(rules_dir)
    active = state.get("active")
    if not active:
        raise RulePackageError("没有可回滚的规则包安装记录")
    backup_dir = active.get("backup_dir") or ""
    existed = active.get("existed") or {}
    restored, removed = [], []
    for base in active.get("files") or []:
        target = os.path.join(rules_dir, base)
        if existed.get(base, False):
            src = os.path.join(backup_dir, base)
            if os.path.isfile(src):
                shutil.copy2(src, target)
                restored.append(base)
        else:
            if os.path.isfile(target):
                os.remove(target)
                removed.append(base)
    history = state.get("history") or []
    state["active"] = None
    state["history"] = history
    state["last_rollback"] = {"at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                              "restored": restored, "removed": removed}
    _write_state(rules_dir, state)
    return {"ok": True, "restored": restored, "removed": removed,
            "backup_dir": backup_dir}


def package_status(rules_dir: str) -> Dict[str, Any]:
    state = _read_state(rules_dir)
    active = state.get("active") or {}
    anchor = os.path.join(rules_dir, TRUST_ANCHOR)
    return {
        "active": active or None,
        "history": (state.get("history") or [])[-5:],
        "trust_anchor": anchor if os.path.isfile(anchor) else "",
        "allowed_files": sorted(ALLOWED_FILES),
    }
