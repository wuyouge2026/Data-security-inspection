# -*- coding: utf-8 -*-
"""生成 DSRA-EVI1 取证包黄金样例（Python 侧），供 Go crypto/evipack_test.go 互验。

与 dsra_software/evidence_package.py 同格式：
    MAGIC("DSRA-EVI1:") + salt(16) + iv(16) + AES-256-CBC( zip(manifest.json + files) )
    密钥 = PBKDF2(password, salt, dkLen=32, count=100_000)  # 默认 PRF HMAC-SHA1

用法：python evi_gen.py <输出路径>
"""
import hashlib
import io
import json
import os
import sys
import zipfile

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util.Padding import pad

MAGIC = b"DSRA-EVI1:"
PASSWORD = "golden-pass-2026"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main(out_path: str) -> None:
    files = [
        ("evidence_a.txt", "互验样例 A：身份证 11010519491231002X".encode("utf-8")),
        ("evidence_b.json", b'{"finding": "weak_password", "user": "root"}'),
    ]
    entries = []
    prev = "0" * 64
    for arc, data in files:
        digest = _sha256_hex(data)
        chain = _sha256_hex((prev + arc + digest).encode("utf-8"))
        entries.append({"path": arc, "size": len(data), "sha256": digest,
                        "prev_hash": prev, "hash": chain})
        prev = chain
    manifest = {
        "format": "dsra-evi",
        "version": "1.0",
        "created_at": "2026-12-04 10:00:00",
        "meta": {"source": "python-golden"},
        "entries": entries,
        "root_hash": prev,
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        for arc, data in files:
            zf.writestr(arc, data)
    raw = buf.getvalue()
    salt = bytes(range(16))  # 固定 salt 保证样例可复现
    key = PBKDF2(PASSWORD, salt, dkLen=32, count=100_000)
    cipher = AES.new(key, AES.MODE_CBC)
    payload = MAGIC + salt + cipher.iv + cipher.encrypt(pad(raw, AES.block_size))
    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
    with open(out_path, "wb") as fh:
        fh.write(payload)
    print("OK:", os.path.abspath(out_path))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "testdata/golden/evi_golden.evi")
