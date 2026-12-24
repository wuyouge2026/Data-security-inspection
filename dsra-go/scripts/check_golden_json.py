# -*- coding: utf-8 -*-
"""校验 Go 测试内嵌的 goldenBundle JSON。"""
import json
import re

src = open(r"D:\AI编程项目\DSRAv2.00411\dsra_software\dsra-go\services\evidence_import_test.go",
           encoding="utf-8").read()
m = re.search(r"goldenBundle = `(.+?)`", src, re.S)
try:
    obj = json.loads(m.group(1))
    print("F1 bundle JSON OK, findings:", len(obj.get("findings", [])))
except Exception as e:
    print("F1 ERR:", e)

src2 = open(r"D:\AI编程项目\DSRAv2.00411\dsra_software\dsra-go\services\f3_test.go",
            encoding="utf-8").read()
m2 = re.search(r"feed := `(.+?)`", src2, re.S)
try:
    obj2 = json.loads(m2.group(1))
    print("F3 feed JSON OK, items:", len(obj2.get("CVE_Items", [])))
except Exception as e:
    print("F3 ERR:", e)
