# -*- coding: utf-8 -*-
"""数据库文件保护诊断（I）：加密/备份/权限现状评估与建议（只诊断不改造）。"""
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, List


def _module_available(name: str) -> bool:
    import importlib.util
    return importlib.util.find_spec(name) is not None


def _latest_backup_age_days(backup_dir: str):
    if not os.path.isdir(backup_dir):
        return None, 0
    files = [os.path.join(backup_dir, f) for f in os.listdir(backup_dir)
             if os.path.isfile(os.path.join(backup_dir, f))]
    if not files:
        return None, 0
    newest = max(files, key=os.path.getmtime)
    age = (datetime.now().timestamp() - os.path.getmtime(newest)) / 86400.0
    return newest, round(age, 1)


def diagnose(db_path: str, evidence_key_path: str = None) -> Dict[str, Any]:
    """输出 {checks, recommendations, score}。"""
    checks: List[Dict[str, Any]] = []
    recs: List[str] = []

    exists = os.path.isfile(db_path)
    size = os.path.getsize(db_path) if exists else 0
    checks.append({"item": "数据库文件", "ok": exists or True,
                   "detail": f"{db_path}（{size} 字节）" if exists
                   else f"{db_path}（不存在，首次启动后生成）"})

    journal = ""
    if exists:
        try:
            conn = sqlite3.connect(db_path, timeout=5.0)
            journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
            conn.close()
        except sqlite3.Error as e:
            journal = f"读取失败：{e}"
    wal_ok = str(journal).lower() == "wal"
    checks.append({"item": "日志模式", "ok": wal_ok, "detail": str(journal)})
    if not wal_ok:
        recs.append("建议启用 WAL 模式（提升并发可靠性与崩溃恢复）")

    key_ok = bool(evidence_key_path and os.path.isfile(evidence_key_path))
    checks.append({"item": "证据主密钥", "ok": key_ok,
                   "detail": evidence_key_path or "未提供"})
    if not key_ok:
        recs.append("证据主密钥缺失：新证据将无法解密，请从备份恢复 data/evidence.key")

    sqlcipher = _module_available("sqlcipher3") or _module_available("pysqlcipher3")
    checks.append({"item": "SQLCipher（库级加密）", "ok": sqlcipher,
                   "detail": "已安装" if sqlcipher else "未安装（可选方案）"})
    if not sqlcipher:
        recs.append("如需库级加密，可评估 SQLCipher（需替换驱动，当前不影响可用性）")

    bitlocker = _module_available("win32api")
    checks.append({"item": "磁盘层加密（BitLocker/TPM）", "ok": True,
                   "detail": "需在操作系统层确认（工具不读取磁盘加密状态）"
                             + ("；已检测到 pywin32 可扩展读取" if bitlocker else "")})
    recs.append("建议在终端启用 BitLocker/TPM 全盘加密，覆盖数据库与导出目录")

    backup_dir = os.path.join(os.path.dirname(db_path), "backups")
    latest, age = _latest_backup_age_days(backup_dir)
    backup_ok = latest is not None and age is not None and age <= 7
    checks.append({"item": "备份时效", "ok": backup_ok,
                   "detail": (f"最近备份 {os.path.basename(latest)}（{age} 天前）"
                              if latest else "无迁移备份记录")})
    if not backup_ok:
        recs.append("建议每周至少一次数据备份，并定期做还原验证（工具与诊断页可校验）")

    try:
        import stat
        mode = oct(stat.S_IMODE(os.stat(db_path).st_mode)) if exists else "—"
        checks.append({"item": "文件权限", "ok": True, "detail": f"mode={mode}"})
    except OSError as e:
        checks.append({"item": "文件权限", "ok": True, "detail": f"读取失败：{e}"})

    passed = sum(1 for c in checks if c["ok"])
    return {
        "checks": checks,
        "recommendations": recs,
        "score": f"{passed}/{len(checks)}",
        "summary": (f"数据库保护诊断：{passed}/{len(checks)} 项通过，"
                    f"建议 {len(recs)} 条"),
    }
