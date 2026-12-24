# -*- coding: utf-8 -*-
"""
P2 生产就绪修复 —— 回归验证脚本（无头，不启动 GUI）

验证目标：
1. users 表 must_change_password 迁移（新库自动加列 / 旧库迁移存量置 1）
2. create_default_admin 创建的默认管理员强制改密
3. DatabaseManager.change_password 全流程（原密码错误/弱密码/相同密码/成功）
4. EncryptionUtil 二进制加解密往返
5. EvidenceFileUtil 证据加密落盘 / 查看 / 历史明文兼容
6. UI 导入与强制改密门禁、修改密码菜单源级断言

运行：python test_p2_features.py
"""
import os
import sys
import sqlite3
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

PASS, FAIL = 0, 0
FAILURES = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        FAILURES.append(f"{name} {detail}")
        print(f"  [FAIL] {name} {detail}")


def get_columns(db_path, table):
    conn = sqlite3.connect(db_path)
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
    conn.close()
    return cols


print("[1/5] 新库初始化：must_change_password 迁移 + 默认管理员强制改密")
from database import DatabaseManager
from utils import PasswordUtil, EncryptionUtil, EvidenceFileUtil

tmpdir = tempfile.mkdtemp(prefix="dsra_p2_test_")
db_path = os.path.join(tmpdir, "p2_new.db")
db = DatabaseManager(db_path=db_path)

check("users has column", "must_change_password" in get_columns(db_path, "users"))
ok = db.create_default_admin()
check("create admin", ok is True)
conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
row = conn.execute("SELECT * FROM users WHERE username='admin'").fetchone()
conn.close()
check("admin must_change=1", row['must_change_password'] == 1)
check("admin bcrypt verify", PasswordUtil.verify_password("admin123", row['password_hash']))

print("[2/5] change_password 全流程")
ok, msg = db.change_password(row['id'], "wrong-old", "NewPass#123")
check("wrong old pwd rejected", not ok, msg)
ok, msg = db.change_password(row['id'], "admin123", "12345678")
check("weak pwd rejected", not ok, msg)
ok, msg = db.change_password(row['id'], "admin123", "admin123")
check("same-as-old rejected", not ok, msg)
ok, msg = db.change_password(row['id'], "admin123", "NewPass#123")
check("change success", ok, msg)

conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
row2 = conn.execute("SELECT * FROM users WHERE username='admin'").fetchone()
conn.close()
check("flag cleared", row2['must_change_password'] == 0)
check("new hash verify", PasswordUtil.verify_password("NewPass#123", row2['password_hash']))
check("old pwd rejected after change", not PasswordUtil.verify_password("admin123", row2['password_hash']))

print("[3/5] 旧库迁移：无标记列的存量用户被置为强制改密")
old_path = os.path.join(tmpdir, "p2_legacy.db")
conn = sqlite3.connect(old_path)
conn.execute('''
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_login TIMESTAMP,
        is_active BOOLEAN DEFAULT 1
    )
''')
conn.execute(
    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
    ("legacy_user", "legacyhash", "evaluator"),
)
conn.commit()
conn.close()

db_legacy = DatabaseManager(db_path=old_path)
check("legacy column added", "must_change_password" in get_columns(old_path, "users"))
conn = sqlite3.connect(old_path)
legacy_flag = conn.execute(
    "SELECT must_change_password FROM users WHERE username='legacy_user'"
).fetchone()[0]
conn.close()
check("legacy user flagged", legacy_flag == 1, f"got {legacy_flag}")

print("[4/5] 加密工具：二进制往返 + 证据文件")
key = EncryptionUtil.generate_key("dsra_encryption_key")
secret = "机密数据 confidential 123".encode("utf-8")
ct = EncryptionUtil.encrypt_bytes(secret, key)
check("bytes roundtrip", EncryptionUtil.decrypt_bytes(ct, key) == secret)
check("ciphertext != plain", secret not in ct)

src = os.path.join(tmpdir, "evidence_src.png")
src_bytes = b"\x89PNG\r\n\x1a\n" + os.urandom(2048) + b"TRAILING-DATA"
with open(src, "wb") as f:
    f.write(src_bytes)

enc_path = os.path.join(tmpdir, "1_evidence.png")
written = EvidenceFileUtil.encrypt_file_to(src, enc_path)
check("encrypt writes file", written > 0 and os.path.getsize(enc_path) == written)
check("is_encrypted True", EvidenceFileUtil.is_encrypted(enc_path))
with open(enc_path, "rb") as f:
    on_disk = f.read()
check("plaintext not on disk", src_bytes[:16] != on_disk[:16] and src_bytes not in on_disk)

view_path = EvidenceFileUtil.open_for_view(enc_path)
check("view path differs", view_path != enc_path)
with open(view_path, "rb") as f:
    check("decrypt roundtrip", f.read() == src_bytes)

plain_path = os.path.join(tmpdir, "legacy_plain.png")
with open(plain_path, "wb") as f:
    f.write(src_bytes)
check("legacy not encrypted", not EvidenceFileUtil.is_encrypted(plain_path))
check("legacy passthrough", EvidenceFileUtil.open_for_view(plain_path) == plain_path)

try:
    EvidenceFileUtil.decrypt_payload(b"NOT-MAGIC" + os.urandom(64))
    check("reject non-magic payload", False, "no exception raised")
except ValueError:
    check("reject non-magic payload", True)
except Exception as e:
    check("reject non-magic payload", False, f"wrong exc: {e}")

print("[5/5] UI 导入与门禁/菜单源级断言")
from ui.change_password_dialog import ChangePasswordDialog  # noqa: F401
from ui.main_window import MainWindow  # noqa: F401
check("import ui modules", True)

import inspect
src_main = inspect.getsource(MainWindow)
check("forced change gate", "must_change_password" in src_main and "ChangePasswordDialog" in src_main)
check("change pwd menu", "修改密码" in src_main and "_change_password" in src_main)
check("self actions wired", "_self_actions" in src_main)

src_item = inspect.getsource(__import__('ui.interview_item_widget', fromlist=['EvidenceUploader']).EvidenceUploader)
# 整改 R5 后上传走 encrypt_to_evidence_dir（唯一文件名 + V2 加密），加密要求不变
check("evidence upload encrypted", "encrypt_to_evidence_dir" in src_item and "copy2" not in src_item)

print()
print(f"===== RESULT: PASS={PASS} FAIL={FAIL} =====")
if FAILURES:
    print("FAILED ITEMS:")
    for f in FAILURES:
        print(" -", f)
sys.exit(1 if FAIL else 0)
