# -*- coding: utf-8 -*-
"""取证包（F：链式哈希 + 加密 .evi 单文件）。

结构：
    manifest.json   {format, created_at, entries:[{path,size,sha256,prev_hash,hash}]}
    <证据文件...>
整体 zip 后使用 AES-256-CBC 加密：
    b"DSRA-EVI1:" + salt(16) + iv(16) + ciphertext
    密钥 = PBKDF2(password, salt, 100_000)

校验：
    解密 → 解包 → 逐文件 sha256 比对 → 链式 hash 校验（hash_i = sha256(prev+path+sha256)）
"""
import base64
import hashlib
import io
import json
import os
import zipfile
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

MAGIC = b"DSRA-EVI1:"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _derive(password: str, salt: bytes) -> bytes:
    from Crypto.Protocol.KDF import PBKDF2
    return PBKDF2(password, salt, dkLen=32, count=100_000)


def build_evi(paths: Iterable[Any], out_path: str, password: str,
              meta: Dict[str, Any] = None) -> str:
    """生成加密取证包。

    Args:
        paths: 文件路径列表，或 (path, arcname) 二元组
        out_path: 输出 .evi 路径
        password: 加密口令（非空）
        meta: 附加元信息（项目/任务/授权凭证等）
    """
    if not password:
        raise ValueError("取证包口令不能为空")
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad

    entries = []
    prev = "0" * 64
    files = []
    for item in paths:
        if isinstance(item, (tuple, list)):
            src, arc = item[0], item[1]
        else:
            src, arc = item, os.path.basename(item)
        if not os.path.isfile(src):
            raise FileNotFoundError(src)
        data = open(src, "rb").read()
        digest = _sha256_bytes(data)
        chain = _sha256_bytes((prev + arc + digest).encode("utf-8"))
        entries.append({"path": arc, "size": len(data), "sha256": digest,
                        "prev_hash": prev, "hash": chain})
        prev = chain
        files.append((arc, data))

    manifest = {
        "format": "dsra-evi",
        "version": "1.0",
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "meta": meta or {},
        "entries": entries,
        "root_hash": prev,
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json",
                    json.dumps(manifest, ensure_ascii=False, indent=2))
        for arc, data in files:
            zf.writestr(arc, data)
    raw = buf.getvalue()
    salt = os.urandom(16)
    key = _derive(password, salt)
    cipher = AES.new(key, AES.MODE_CBC)
    payload = MAGIC + salt + cipher.iv + cipher.encrypt(pad(raw, AES.block_size))
    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
    with open(out_path, "wb") as fh:
        fh.write(payload)
    return os.path.abspath(out_path)


def verify_evi(path: str, password: str) -> Dict[str, Any]:
    """解密并校验取证包：文件哈希 + 链式 hash + root_hash。"""
    result: Dict[str, Any] = {"ok": False, "manifest": {}, "errors": [],
                              "files": []}
    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad

        with open(path, "rb") as fh:
            payload = fh.read()
        if not payload.startswith(MAGIC):
            raise ValueError("不是 DSRA-EVI1 取证包")
        body = payload[len(MAGIC):]
        salt, iv, ct = body[:16], body[16:32], body[32:]
        key = _derive(password, salt)
        raw = unpad(AES.new(key, AES.MODE_CBC, iv=iv).decrypt(ct), AES.block_size)
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            names = set(zf.namelist())
            prev = "0" * 64
            for entry in manifest.get("entries", []):
                arc = entry.get("path")
                if arc not in names:
                    result["errors"].append(f"缺少文件：{arc}")
                    continue
                data = zf.read(arc)
                if _sha256_bytes(data) != entry.get("sha256"):
                    result["errors"].append(f"文件哈希不匹配：{arc}")
                if entry.get("prev_hash") != prev:
                    result["errors"].append(f"链式哈希断裂：{arc}")
                chain = _sha256_bytes((prev + arc + entry["sha256"]).encode("utf-8"))
                if chain != entry.get("hash"):
                    result["errors"].append(f"链式哈希不匹配：{arc}")
                prev = chain
                result["files"].append({"path": arc, "size": entry.get("size")})
            if manifest.get("root_hash") != prev:
                result["errors"].append("root_hash 不匹配（包内容被改动）")
            result["manifest"] = manifest
            result["ok"] = not result["errors"]
    except Exception as e:
        result["errors"].append(f"解密/校验失败：{e}")
    return result
