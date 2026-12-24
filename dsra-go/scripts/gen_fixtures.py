# -*- coding: utf-8 -*-
"""
P0 黄金样例夹具生成脚本（在 Python 版源码环境下运行）

生成（输出至 dsra-go/testdata/golden/）：
1. pbkdf2_key.hex       —— Python 版 EvidenceFileUtil.get_key() 派生密钥（Go 侧逐字节比对）
2. enc1_sample.bin      —— Python 版加密的 DSRA-ENC1 证据文件（Go 侧解密验证）
3. bcrypt_hash.txt      —— Python 版 bcrypt 哈希（Go 侧验证）
4. risk_matrix.json     —— Python 版 risk_engine 全矩阵输出（标准 15 格 + 乘积法 25 组合）
5. dsra_python.db       —— Python 版 DatabaseManager 创建的真实库（admin + 项目，Go 侧打开升级验证）
6. interview_items.json —— 题库副本（Go 侧导入验证）

运行：python scripts/gen_fixtures.py
"""
import json
import os
import shutil
import sys

DSRA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
GOLDEN = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "testdata", "golden"))

sys.path.insert(0, DSRA_DIR)

from utils import EvidenceFileUtil, PasswordUtil, EncryptionUtil  # noqa: E402
from risk_engine import assess_risk_standard, assess_risk  # noqa: E402

PLAIN = "DSRA-GO-INTEROP-TEST-2026-11-09 中文兼容测试 OK"
PASSWORD = "Dsra@2026"


def main():
    os.makedirs(GOLDEN, exist_ok=True)

    # 1. PBKDF2 派生密钥（十六进制）
    key = EvidenceFileUtil.get_key()
    with open(os.path.join(GOLDEN, "pbkdf2_key.hex"), "w", encoding="ascii") as f:
        f.write(key.hex())

    # 2. DSRA-ENC1 加密证据文件
    payload = EvidenceFileUtil.MAGIC + EncryptionUtil.encrypt_bytes(PLAIN.encode("utf-8"), key)
    with open(os.path.join(GOLDEN, "enc1_sample.bin"), "wb") as f:
        f.write(payload)

    # 3. bcrypt 哈希
    h = PasswordUtil.hash_password(PASSWORD)
    with open(os.path.join(GOLDEN, "bcrypt_hash.txt"), "w", encoding="ascii") as f:
        f.write(h)

    # 4. 风险矩阵黄金样例
    matrix = {
        "standard": [[h, l, assess_risk_standard(h, l)[2]]
                     for h in range(1, 6) for l in range(1, 4)],
        "multiplication": [[h, l, *assess_risk(h, l)]
                           for h in range(1, 6) for l in range(1, 6)],
    }
    with open(os.path.join(GOLDEN, "risk_matrix.json"), "w", encoding="utf-8") as f:
        json.dump(matrix, f, ensure_ascii=False, indent=1)

    # 5. Python 版真实数据库（含默认管理员与一个项目）
    db_path = os.path.join(GOLDEN, "dsra_python.db")
    if os.path.exists(db_path):
        os.remove(db_path)
    from database import DatabaseManager  # noqa: E402
    db = DatabaseManager(db_path=db_path)
    db.create_default_admin()  # 对齐真实首次启动行为（users 表须有 admin）
    conn = db._get_connection()
    conn.execute(
        "INSERT INTO projects (name, organization, status) VALUES (?, ?, ?)",
        ("Python黄金样例项目", "互验单位", "in_progress"),
    )
    conn.commit()
    db._close_conn(conn)

    # 6. 题库副本
    shutil.copy(
        os.path.join(DSRA_DIR, "interview_items_from_markdown.json"),
        os.path.join(GOLDEN, "interview_items.json"),
    )

    manifest = {
        "generated_at": "2026-11-09",
        "plaintext_of_enc1_sample": PLAIN,
        "bcrypt_password": PASSWORD,
        "pbkdf2_password": "dsra_encryption_key",
        "dsra_version": "Python v1.1.0",
    }
    with open(os.path.join(GOLDEN, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    print("fixtures written to:", GOLDEN)
    for name in sorted(os.listdir(GOLDEN)):
        p = os.path.join(GOLDEN, name)
        print(f"  {name}  {os.path.getsize(p)} bytes")


if __name__ == "__main__":
    main()
