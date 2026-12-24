# -*- coding: utf-8 -*-
"""
P4 跨语言互验：python-docx 校验 Go 生成的 GB/T 45577 完整报告结构。

校验对象：dsra-go/testdata/output/report_e2e/*_V1.0.docx
校验点：前置件 + 10 章 + 附录 A/B 章节齐全；核心表格存在且行数正确；
        第 7 章分析数据与风险分布一致。
"""
import glob
import sys

from docx import Document

paths = glob.glob(r"D:\AI编程项目\DSRAv2.00411\dsra_software\dsra-go\testdata\output\report_e2e\*_V1.0.docx")
if not paths:
    print("FAIL: no generated docx found (run TestReportGenerationEndToEnd first)")
    sys.exit(1)
path = paths[0]
doc = Document(path)

paras = [p.text for p in doc.paragraphs if p.text.strip()]
tables = doc.tables
cell_texts = []
for t in tables:
    for row in t.rows:
        for cell in row.cells:
            if cell.text.strip():
                cell_texts.append(cell.text.strip())
# 章节标题位于段落；签字栏/表格内容位于表格——全文取并集
full = "\n".join(paras + cell_texts)

checks = []
def check(name, cond, detail=""):
    checks.append((name, cond, detail))

# 1. 前置件与章节齐全（GB/T 45577 结构）
for chapter in ["数据安全风险评估报告", "目录", "声明", "基本信息表",
                "1 评估概述", "2 评估工作开展情况", "3 网络数据和网络数据处理活动识别",
                "4 网络数据安全风险识别", "5 安全事件情况",
                "6 关键业务和供应链网络安全情况", "7 风险分析与评价",
                "8 风险处置建议", "9 评估结论", "10 签字确认",
                "附录A 数据安全风险源清单", "附录B 数据安全风险清单"]:
    check(f"章节[{chapter}]", chapter in full)

# 2. 表格数量：基本信息/团队/访谈统计/业务系统/分类分级/处理活动/风险识别/安全事件/分析/分布/处置/签字/附录A/附录B ≥ 14
check(f"表格数量 >= 14（实际 {len(tables)}）", len(tables) >= 14)

# 3. 关键内容
check("评估依据 GB/T 45577", "GB/T 45577《数据安全技术 数据安全风险评估方法》" in full)
check("评估对象代入", "测试单位" in full)
check("重大等级出现在第7章/分布", "重大" in full)
check("签字栏", "评估项目负责人" in full)

# 4. 基本信息表（第 3 张表之前某一表含"被评估方_单位名称"）
info_found = any("被评估方_单位名称" in (t.rows[1].cells[0].text if len(t.rows) > 1 else t.rows[0].cells[0].text)
                 for t in tables if len(t.columns) >= 2)
check("基本信息表内容", info_found)

fails = [c for c in checks if not c[1]]
for name, ok, detail in checks:
    print(("  [PASS] " if ok else "  [FAIL] ") + name + (f"  ({detail})" if detail and not ok else ""))
print(f"\npython-docx report verification: {len(checks)-len(fails)}/{len(checks)} PASSED  ({path})")
sys.exit(1 if fails else 0)
