# -*- coding: utf-8 -*-
"""
审计整改验收测试（对应 .project/audit/py-代码审计整改清单.md）

覆盖项：
    R1  _get_connection 锁泄漏修复（死锁消除）
    R2a 证据密钥治理（V2 随机主密钥 / V1 历史兼容 / 常量密钥不可解密 V2）
    R3  协作式取消（敏感扫描取消语义）
    R4  cleanup_temp_files 仅清孤儿文件
    R5  证据落盘唯一文件名（防同名覆盖）
    R6  删除记录同步清理磁盘文件（证据/项目）
    R7  备份 Backup API + 恢复完整性校验
    R8  操作日志按保留天数清理
    R15 LIKE 通配符转义

运行：python test_audit_fixes.py（独立脚本，退出码 0=全通过）
"""

import os
import sys
import time
import shutil
import sqlite3
import tempfile
import base64

PASS = 0
FAIL = 0
FAILURES = []


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  [OK] {name}")
    else:
        FAIL += 1
        FAILURES.append(f"{name} {detail}")
        print(f"  [FAIL] {name}  {detail}")


# ---- 准备：独立临时工作区，不触碰真实 data/ 与证据密钥 ----
BASE = tempfile.mkdtemp(prefix="dsra_audit_")

from utils import EvidenceFileUtil, EncryptionUtil
from database import DatabaseManager
from config import DB_ENCRYPTION_KEY

KEY_PATH = os.path.join(BASE, "evidence.key")
# 密钥文件指向临时目录，避免测试创建/读取真实生产密钥
EvidenceFileUtil._key_file_path = classmethod(lambda cls: KEY_PATH)
EvidenceFileUtil._master_secret = None


def make_db(name="t.db"):
    return DatabaseManager(db_path=os.path.join(BASE, name))


def raw_insert(db, sql, params=()):
    """外直连插入（临时库，绕过 FK 便于构造隔离测试数据）"""
    conn = sqlite3.connect(db.db_path)
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


print("[1/9] R1 锁泄漏修复")
db1 = make_db("r1.db")
import sqlite3 as _sq

_orig_connect = _sq.connect


def _boom(*args, **kwargs):
    raise _sq.OperationalError("simulated connect failure")


_sq.connect = _boom
raised = False
try:
    db1._get_connection()
except Exception:
    raised = True
finally:
    _sq.connect = _orig_connect
check("connect 失败时异常抛出", raised)
lock_free = db1._lock.acquire(blocking=False)
if lock_free:
    db1._lock.release()
check("锁已释放（可再次获取）", lock_free)
ok_after = True
try:
    with db1._conn_ctx() as conn:
        conn.execute("SELECT 1").fetchone()
except Exception:
    ok_after = False
check("后续数据库操作正常", ok_after)

print("[2/9] R2a 证据密钥治理")
src = os.path.join(BASE, "secret.txt")
with open(src, "w", encoding="utf-8") as f:
    f.write("机密内容-审计整改验证")

ev_dir = os.path.join(BASE, "ev")
os.makedirs(ev_dir, exist_ok=True)
dst = os.path.join(ev_dir, "a.enc")
EvidenceFileUtil.encrypt_file_to(src, dst)
check("加密落盘（V2 头）", open(dst, "rb").read(10) == EvidenceFileUtil.MAGIC_V2)
check("is_encrypted 识别 V2", EvidenceFileUtil.is_encrypted(dst))
check("密钥文件已生成(32B)",
      os.path.exists(KEY_PATH)
      and len(base64.b64decode(open(KEY_PATH, "rb").read())) == 32)

raw = open(dst, "rb").read()
check("V2 解密还原",
      EvidenceFileUtil.decrypt_payload(raw).decode("utf-8") == "机密内容-审计整改验证")

legacy_key = EncryptionUtil.generate_key(DB_ENCRYPTION_KEY)
body = raw[len(EvidenceFileUtil.MAGIC_V2):]
try:
    EncryptionUtil.decrypt_bytes(body[16:], legacy_key)
    const_rejected = False
except Exception:
    const_rejected = True
check("公开常量密钥无法解密 V2", const_rejected)

v1_payload = (EvidenceFileUtil.MAGIC_V1
              + EncryptionUtil.encrypt_bytes("历史证据".encode(), EvidenceFileUtil.get_key()))
check("V1 历史文件可解密",
      EvidenceFileUtil.decrypt_payload(v1_payload).decode("utf-8") == "历史证据")

plain = os.path.join(BASE, "plain.txt")
with open(plain, "wb") as f:
    f.write(b"plain")
check("历史明文文件直通", EvidenceFileUtil.open_for_view(plain) == plain)
view = EvidenceFileUtil.open_for_view(dst)
check("open_for_view 解密可读",
      os.path.exists(view)
      and open(view, "rb").read() == "机密内容-审计整改验证".encode("utf-8"))

print("[3/9] R3 协作式取消（扫描语义）")
from sensitive_scanner import run_check_with_fallback

csvf = os.path.join(BASE, "sample.csv")
with open(csvf, "w", encoding="utf-8") as f:
    f.write("1,2,3\n" * 200)
res = run_check_with_fallback(csvf, cancel_check=lambda: True)
check("取消后返回 SCAN-CANCEL", res.file_error == "扫描已取消")

print("[4/9] R4 孤儿文件清理")
db4 = make_db("r4.db")
ev4 = os.path.join(os.path.dirname(db4.db_path), "evidence")
os.makedirs(ev4, exist_ok=True)
ref_file = os.path.join(ev4, "file_ref.txt")
orphan = os.path.join(ev4, "file_orphan.txt")
with open(ref_file, "w") as f:
    f.write("referenced")
with open(orphan, "w") as f:
    f.write("orphan")
old = time.time() - 8 * 86400
os.utime(ref_file, (old, old))
os.utime(orphan, (old, old))
raw_insert(db4, "INSERT INTO evidence_materials "
                "(project_id, result_id, file_name, file_path, file_size, file_type) "
                "VALUES (1, 1, 'r', ?, 5, 'txt')", (ref_file,))
db4.cleanup_temp_files(days_old=7)
check("被引用的历史证据文件保留", os.path.exists(ref_file))
check("孤儿文件已删除", not os.path.exists(orphan))

print("[5/9] R5 证据落盘唯一文件名")
up = os.path.join(BASE, "up")
os.makedirs(up, exist_ok=True)
p1, h1, _w1 = EvidenceFileUtil.encrypt_to_evidence_dir(up, 7, src, "报告.pdf")
p2, h2, _w2 = EvidenceFileUtil.encrypt_to_evidence_dir(up, 7, src, "报告.pdf")
check("同名两次上传落盘路径不同", p1 != p2 and os.path.exists(p1) and os.path.exists(p2))
check("同内容哈希一致", h1 == h2)
b1 = os.path.basename(p1)
parts = b1.split("_")
check("落盘名含 result_id/时间戳/哈希段", b1.startswith("7_") and len(parts) >= 4)
check("保留原始文件名", "报告.pdf" in b1)

print("[6/9] R6 删除记录同步清文件")
db6 = make_db("r6.db")
ev6 = os.path.join(os.path.dirname(db6.db_path), "evidence")
os.makedirs(ev6, exist_ok=True)
f1 = os.path.join(ev6, "e1.bin")
with open(f1, "wb") as f:
    f.write(b"x")
eid = raw_insert(db6, "INSERT INTO evidence_materials "
                     "(project_id, result_id, file_name, file_path, file_size, file_type) "
                     "VALUES (1, 1, 'e1', ?, 1, 'bin')", (f1,))
ret = db6.delete_evidence(eid)
check("delete_evidence 返回路径", ret == f1)
check("落盘文件已删除", not os.path.exists(f1))
check("不存在的证据ID返回 None", db6.delete_evidence(999999) is None)

f2 = os.path.join(ev6, "e2.bin")
with open(f2, "wb") as f:
    f.write(b"y")
pid = raw_insert(db6, "INSERT INTO projects (name, organization) VALUES ('P', 'O')")
raw_insert(db6, "INSERT INTO evidence_materials "
                "(project_id, result_id, file_name, file_path, file_size, file_type) "
                "VALUES (?, 1, 'e2', ?, 1, 'bin')", (pid, f2))
check("delete_project 成功", db6.delete_project(pid) is True)
check("项目证据文件已清理", not os.path.exists(f2))

print("[7/9] R7 备份恢复")
db7 = make_db("r7.db")
db7.create_default_admin()
bk = os.path.join(BASE, "r7.bak")
backup_info = db7.backup_database(bk)
# 整改 O12：备份默认加密留存（DSRA-ENC2 头），恢复链路自动解密校验
check("备份文件为加密格式（O12）",
      open(bk, "rb").read(10) == b"DSRA-ENC2:" and backup_info.get("encrypted") is True)
raw_insert(db7, "UPDATE users SET username='changed' WHERE id=1")
db7.restore_database(bk)
conn = sqlite3.connect(db7.db_path)
name_now = conn.execute("SELECT username FROM users WHERE id=1").fetchone()[0]
conn.close()
check("恢复还原数据", name_now == "admin")
bad = os.path.join(BASE, "notdb.txt")
with open(bad, "w") as f:
    f.write("hello")
rejected = False
try:
    db7.restore_database(bad)
except ValueError:
    rejected = True
check("非 SQLite 文件被拒绝", rejected)

print("[8/9] R8 日志保留清理")
db8 = make_db("r8.db")
raw_insert(db8, "INSERT INTO operation_logs "
                "(user_id, operation_type, operation_module, operation_content, "
                "operation_result, created_at) "
                "VALUES (1, 't', 'm', 'old', 'ok', '2020-01-01 10:00:00')")
raw_insert(db8, "INSERT INTO operation_logs "
                "(user_id, operation_type, operation_module, operation_content, "
                "operation_result) VALUES (1, 't', 'm', 'new', 'ok')")
n = db8.cleanup_operation_logs(days_old=30)
check("过期日志被删除", n == 1)
conn = sqlite3.connect(db8.db_path)
kept = conn.execute(
    "SELECT COUNT(*) FROM operation_logs WHERE operation_content='new'").fetchone()[0]
gone = conn.execute(
    "SELECT COUNT(*) FROM operation_logs WHERE operation_content='old'").fetchone()[0]
conn.close()
check("期内日志保留", kept == 1 and gone == 0)

print("[9/9] R15 LIKE 通配符转义")
db9 = make_db("r9.db")
db9.create_default_admin()
db9.log_operation(1, "t", "system", "c", "ok")
db9.log_operation(1, "t", "interview", "c", "ok")
db9.log_operation(1, "t", "100%", "c", "ok")
_rows, total = db9.get_operation_logs(operation_module="%")
check("% 按字面匹配", total == 1 and _rows[0]["operation_module"] == "100%")
_rows2, total2 = db9.get_operation_logs(operation_module="sys")
check("普通模糊查询仍有效", total2 == 1)

print()
print(f"===== RESULT: PASS={PASS} FAIL={FAIL} =====")
if FAILURES:
    print("FAILED ITEMS:")
    for item in FAILURES:
        print(f"  - {item}")

try:
    shutil.rmtree(BASE, ignore_errors=True)
except Exception:
    pass

sys.exit(1 if FAIL else 0)
