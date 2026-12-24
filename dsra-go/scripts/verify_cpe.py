# -*- coding: utf-8 -*-
"""验证 NVD CPE 匹配查询。"""
import sqlite3
import json

path = r"D:\AI编程项目\DSRAv2.00411\dsra_software\dsra-go\release\DSRA-Go-v2.0.0\data\dsra-go.db"
conn = sqlite3.connect(path)

def cpe_product_of(uri):
    parts = uri.split(":")
    return parts[4].lower().strip('"') if len(parts) > 4 else ""

def cpe_version_of(uri):
    parts = uri.split(":")
    return parts[5].strip('"') if len(parts) > 5 else ""

def cmp_ver(a, b):
    pa = [int(x) for x in a.replace("-", ".").replace("_", ".").split(".") if x.isdigit() or x == ""]
    pb = [int(x) for x in b.replace("-", ".").replace("_", ".").split(".") if x.isdigit() or x == ""]
    pa = [x for x in pa if True]
    pb = [x for x in pb if True]
    n = max(len(pa), len(pb))
    pa += [0] * (n - len(pa))
    pb += [0] * (n - len(pb))
    for i in range(n):
        if pa[i] != pb[i]:
            return -1 if pa[i] < pb[i] else 1
    return 0

def cpe_ver_match(m, version):
    uri = m.get("cpe23Uri", "")
    parts = uri.split(":")
    cpe_ver = parts[5].strip('"') if len(parts) > 5 else ""
    if cpe_ver in ("*", "-"):
        return True
    if version and cmp_ver(version, cpe_ver) == 0:
        return True
    has_range = any(m.get(k) for k in ["versionStartIncluding", "versionEndIncluding", "versionStartExcluding", "versionEndExcluding"])
    if not has_range or not version:
        return False
    if m.get("versionStartIncluding") and cmp_ver(version, m["versionStartIncluding"]) < 0:
        return False
    if m.get("versionStartExcluding") and cmp_ver(version, m["versionStartExcluding"]) <= 0:
        return False
    if m.get("versionEndIncluding") and cmp_ver(version, m["versionEndIncluding"]) > 0:
        return False
    if m.get("versionEndExcluding") and cmp_ver(version, m["versionEndExcluding"]) >= 0:
        return False
    return True

tests = [
    ("log4j", "2.14.1"), ("log4j", "2.17.0"), ("mysql_server", "8.0.30"),
    ("mysql_server", "8.4.1"), ("postgresql", "16.3"), ("redis", "7.0.5"),
    ("nginx", "1.20.0"), ("openssl", "1.0.1f"),
]

print("=== CPE 匹配验证 ===")
for product, version in tests:
    hits = []
    for r in conn.execute("SELECT cve_id, description, cpe_json FROM nvd_cves ORDER BY cve_id"):
        try:
            entries = json.loads(r[2])
        except:
            continue
        for m in entries:
            if cpe_product_of(m.get("cpe23Uri", "")) != product.lower():
                continue
            if cpe_ver_match(m, version):
                hits.append(f"{r[0]}: {r[1]}")
                break
    if hits:
        for h in hits:
            print(f"  [{product} {version}] → {h}")
    else:
        print(f"  [{product} {version}] → 无命中")

conn.close()
