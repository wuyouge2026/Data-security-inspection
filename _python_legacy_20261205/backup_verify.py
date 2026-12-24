# -*- coding: utf-8 -*-
"""备份可用性查验（F，对应 GB/T 45577 3-7-1-004）。

对被评估方提供的备份文件做通用文件级校验：
    - 完整性：SHA-256 摘要 + ZIP 逐条 CRC 校验 / SQLite integrity_check
    - 可用性：格式嗅探（ZIP/SQLite/GZIP/TAR/PGDMP/MySQL dump/SQL），
      可解析则进一步做结构级校验
不依赖目标数据库驱动，适用于评估现场抽样取证。
"""
import gzip
import hashlib
import io
import os
import sqlite3
import tarfile
import tempfile
import zipfile
from typing import Any, Dict, List


def _sniff(path: str) -> str:
    with open(path, "rb") as fh:
        head = fh.read(512)
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if head[:16] == b"SQLite format 3\x00":
        return "sqlite"
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[257:262] == b"ustar":
        return "tar"
    if head[:5] == b"PGDMP":
        return "pgdump"
    low = head.lower()
    if b"mysql dump" in low or b"create table" in low or b"insert into" in low:
        return "sql_text"
    return "unknown"


def verify_backup_file(path: str, deep: bool = True) -> Dict[str, Any]:
    """校验单个备份文件，返回 {ok, format, sha256, size, checks, issues}。

    deep=True 时：SQLite 做"临时副本还原"验证，SQL/PGDMP 文本做语句完整性与截断检查。
    """
    result: Dict[str, Any] = {
        "path": path, "ok": False, "format": "unknown", "sha256": "",
        "size": 0, "checks": [], "issues": [],
    }
    if not os.path.isfile(path):
        result["issues"].append("文件不存在")
        return result
    result["size"] = os.path.getsize(path)
    sha = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            sha.update(chunk)
    result["sha256"] = sha.hexdigest()
    fmt = _sniff(path)
    result["format"] = fmt
    result["checks"].append(f"SHA-256 摘要计算完成（{result['size']} 字节）")

    try:
        if fmt == "zip":
            try:
                with zipfile.ZipFile(path) as zf:
                    bad = zf.testzip()
                    names = zf.namelist()
                    if bad:
                        result["issues"].append(f"ZIP 条目 CRC 校验失败：{bad}")
                    else:
                        result["checks"].append(
                            f"ZIP 结构完整，{len(names)} 个条目全部通过 CRC 校验")
            except Exception as e:
                result["issues"].append(f"ZIP 解析失败：{e}")
        elif fmt == "sqlite":
            try:
                conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
                try:
                    integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
                    if str(integrity).lower() != "ok":
                        result["issues"].append(f"SQLite integrity_check：{integrity}")
                    else:
                        result["checks"].append("SQLite integrity_check = ok（可正常打开）")
                    tables = conn.execute(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    ).fetchone()[0]
                    result["checks"].append(f"库内表数量：{tables}")
                finally:
                    conn.close()
                if deep:
                    import shutil as _shutil
                    tmp = tempfile.mkdtemp()
                    try:
                        copy = os.path.join(tmp, "restore_probe.db")
                        _shutil.copy2(path, copy)
                        rc = sqlite3.connect(copy)
                        try:
                            rc.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
                            result["checks"].append("SQLite 临时副本还原验证通过")
                        finally:
                            rc.close()
                    finally:
                        _shutil.rmtree(tmp, ignore_errors=True)
            except Exception as e:
                result["issues"].append(f"SQLite 打开/校验失败：{e}")
        elif fmt == "gzip":
            try:
                with gzip.open(path, "rb") as fh:
                    fh.read(1 << 20)
                result["checks"].append("GZIP 可解压（抽样读取 1MB 成功）")
            except Exception as e:
                result["issues"].append(f"GZIP 解压失败：{e}")
        elif fmt == "tar":
            try:
                with tarfile.open(path, "r:*") as tf:
                    members = tf.getmembers()
                result["checks"].append(f"TAR 结构可读，{len(members)} 个成员")
            except Exception as e:
                result["issues"].append(f"TAR 解析失败：{e}")
        elif fmt in ("sql_text", "pgdump"):
            result["checks"].append("SQL/PGDMP 文本格式识别成功（结构级校验需目标库还原验证）")
            if deep:
                _check_sql_dump(path, fmt, result)
        else:
            result["issues"].append("未知备份格式，仅完成完整性摘要")
    except Exception as e:
        result["issues"].append(f"校验异常：{e}")

    result["ok"] = not result["issues"]
    return result


def _check_sql_dump(path: str, fmt: str, result: Dict[str, Any]):
    """SQL 备份文本完整性：统计 CREATE TABLE/INSERT，检查尾部是否截断。"""
    import re as _re
    create = insert = 0
    tail = b""
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        for line in fh:
            if line.startswith(b"CREATE TABLE") or line.startswith(b"create table"):
                create += 1
            elif line.startswith(b"INSERT INTO") or line.startswith(b"insert into"):
                insert += 1
            tail = line
    result["checks"].append(
        f"SQL 结构：CREATE TABLE {create} 个、INSERT {insert} 条（{size} 字节）")
    if create == 0:
        result["issues"].append("未发现 CREATE TABLE 语句，可能不是完整备份")
    tail_text = tail.decode("utf-8", errors="ignore").strip().lower()
    if fmt == "sql_text" and tail_text and not tail_text.endswith(";"):
        result["issues"].append("文件末尾语句未以分号结束，可能是截断的备份")
    if fmt == "pgdump":
        result["checks"].append("PGDMP 为自定义格式，需 pg_restore 验证")


def verify_backup_dir(dir_path: str, limit: int = 20) -> List[Dict[str, Any]]:
    """抽样校验目录下备份文件（按修改时间最新优先，最多 limit 个）。"""
    if not os.path.isdir(dir_path):
        raise NotADirectoryError(dir_path)
    files = []
    for name in os.listdir(dir_path):
        p = os.path.join(dir_path, name)
        if os.path.isfile(p) and os.path.getsize(p) > 0:
            files.append((os.path.getmtime(p), p))
    files.sort(reverse=True)
    return [verify_backup_file(p) for _, p in files[:limit]]
