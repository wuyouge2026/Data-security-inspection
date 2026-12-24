# -*- coding: utf-8 -*-
"""
GB/T 45577-2025 标准符合性回归 —— 整改后持续守护

覆盖：
1. 风险评价矩阵与标准 9.3 表 4 全量一致
2. 危害程度 5 级 / 可能性 3 级 / 风险等级 5 级命名
3. 题库对齐附录 A：无占位符、分项结构、人员安全分项存在
4. 题库重种子机制：版本标记 + UPDATE-or-INSERT 保留既有结果关联
5. 数据模型迁移：risks / risk_disposal / projects 新列
6. 报告模板目录无重复
7. RISK_COLORS 标准五级 + 旧键兼容

运行：python test_standard_alignment.py
"""
import os
import sys
import json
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


print("[1/7] 风险评价矩阵与标准 9.3 表 4 一致")
from risk_engine import (
    classify_standard, assess_risk_standard, get_hazard_level_name,
    get_likelihood_level_name, assess_risk, classify_score,  # 乘积法兼容
)

EXPECT_MATRIX = {
    (3, 5): '重大', (3, 4): '重大', (3, 3): '中', (3, 2): '低', (3, 1): '轻微',
    (2, 5): '重大', (2, 4): '高', (2, 3): '低', (2, 2): '低', (2, 1): '轻微',
    (1, 5): '中', (1, 4): '中', (1, 3): '轻微', (1, 2): '轻微', (1, 1): '轻微',
}
for (l, h), expect in EXPECT_MATRIX.items():
    got = classify_standard(h, l)
    check(f"矩阵[可能性{l}x危害{h}]", got == expect, f"期望 {expect} 实际 {got}")

h_name, l_name, level = assess_risk_standard(5, 3)
check("危害5级命名", h_name == '很高')
check("可能性3级命名", l_name == '高')
check("等级5级", level == '重大')
check("越界钳制-可能性", get_likelihood_level_name(9) == '高' and get_likelihood_level_name(0) == '低')
check("越界钳制-危害", get_hazard_level_name(9) == '很高' and get_hazard_level_name(0) == '低')

# 乘积法兼容（历史数据/量化参考路径不破坏）
check("乘积法兼容", assess_risk(5, 5) == (25, 'high') and classify_score(25) == 'high')

print("[2/7] 题库对齐附录 A")
items = json.load(open('interview_items_from_markdown.json', encoding='utf-8'))
codes = {i['ID'] for i in items}
check("题库条数=169", len(items) == 169, f"实际 {len(items)}")
placeholders = [i['ID'] for i in items if '评估分项' in i['评估分项']]
check("无占位符分项", not placeholders, str(placeholders))

subs_by_major = {}
for i in items:
    subs_by_major.setdefault(i['评估大项'], set()).add(i['评估分项'])

check("数据安全管理 8 分项", len(subs_by_major.get('1. 数据安全管理', set())) == 8)
check("数据处理活动 8 分项", len(subs_by_major.get('2. 数据处理活动', set())) == 8)
check("数据安全技术 8 分项", len(subs_by_major.get('3. 数据安全技术', set())) == 8)
check("个人信息保护 9 分项", len(subs_by_major.get('4. 个人信息保护', set())) == 9)

std_a3 = {'3-1. 网络安全防护', '3-2. 身份鉴别与访问控制', '3-3. 监测预警', '3-4. 数据脱敏',
          '3-5. 数据防泄露', '3-6. 数据接口安全', '3-7. 数据备份恢复', '3-8. 安全审计'}
check("A.3 八组分项一致", subs_by_major.get('3. 数据安全技术', set()) == std_a3,
      str(subs_by_major.get('3. 数据安全技术', set()) ^ std_a3))

std_a4 = {'4-1. 个人信息处理基本原则', '4-2. 个人信息告知', '4-3. 个人信息同意', '4-4. 个人信息处理',
          '4-5. 敏感个人信息处理', '4-6. 个人信息主体权利', '4-7. 个人信息安全义务',
          '4-8. 个人信息投诉举报', '4-9. 大型网络平台个人信息保护'}
check("A.4 九组分项一致", subs_by_major.get('4. 个人信息保护', set()) == std_a4,
      str(subs_by_major.get('4. 个人信息保护', set()) ^ std_a4))

check("人员安全分项存在", '1-8. 人员安全管理' in subs_by_major.get('1. 数据安全管理', set()))
check("其他数据处理活动分项存在", '2-8. 其他数据处理活动' in subs_by_major.get('2. 数据处理活动', set()))
check("人员安全条目≥5", sum(1 for i in items if i['评估分项'] == '1-8. 人员安全管理') >= 5)

print("[3/7] 题库重种子机制（临时库）")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from database import DatabaseManager, CURRENT_BANK_VERSION

tmpdb = os.path.join(tempfile.mkdtemp(prefix="dsra_std_test_"), "std.db")
db = DatabaseManager(db_path=tmpdb)

conn = db._get_connection()
cnt = conn.execute("SELECT COUNT(*) FROM interview_items").fetchone()[0]
marker = conn.execute(
    "SELECT config_value FROM system_config WHERE config_key='interview_bank_version'"
).fetchone()
placeholders_db = conn.execute(
    "SELECT COUNT(*) FROM interview_items WHERE sub_category LIKE '%评估分项%'"
).fetchone()[0]
db._close_conn(conn)
check("重种子条数=169", cnt == 169, f"实际 {cnt}")
check("版本标记已写入", bool(marker and marker[0] == CURRENT_BANK_VERSION), str(marker))
check("库内无占位符", placeholders_db == 0, str(placeholders_db))

# 幂等：再次启动不重复插入
db2 = DatabaseManager(db_path=tmpdb)
conn = db._get_connection()
cnt2 = conn.execute("SELECT COUNT(*) FROM interview_items").fetchone()[0]
db._close_conn(conn)
check("重种子幂等", cnt2 == 169, f"实际 {cnt2}")

print("[4/7] 数据模型迁移（标准表1/表5 字段 + 10.3 残余风险 + 5.4 适用情形）")
conn = db._get_connection()


def columns_of(table):
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}


risks_cols = columns_of('risks')
check("risks.risk_type", 'risk_type' in risks_cols)
check("risks.related_activities", 'related_activities' in risks_cols)
disposal_cols = columns_of('risk_disposal')
check("risk_disposal.residual_risk", 'residual_risk' in disposal_cols)
check("risk_disposal.recheck_level", 'recheck_level' in disposal_cols)
projects_cols = columns_of('projects')
for c in ('assessment_type', 'involves_important_data', 'involves_core_data',
          'involves_personal_info', 'data_exit'):
    check(f"projects.{c}", c in projects_cols)
db._close_conn(conn)

print("[5/7] 报告模板目录无重复")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from report_templates.data_security_report_template import TABLE_OF_CONTENTS

chapters = [t['chapter'] for t in TABLE_OF_CONTENTS]
check("目录无重复", len(chapters) == len(set(chapters)),
      str([c for c in chapters if chapters.count(c) > 1]))
check("目录含附录A/B", '附录A 数据安全风险源清单' in chapters and '附录B 数据安全风险清单' in chapters)

print("[6/7] 风险色板标准五级 + 徽章兼容")
from ui import ui_styles as styles

for key in ('critical', 'high', 'medium', 'low', 'minor', 'none'):
    check(f"RISK_COLORS[{key}]", key in styles.RISK_COLORS)
for cn in ('重大', '高', '中', '低', '轻微'):
    style = styles.risk_badge_style(cn)
    check(f"徽章[{cn}]", 'background-color' in style and 'color:' in style)
check("徽章旧键兼容[high]", styles.risk_token_key('high') == 'high')
check("徽章旧键兼容[low]", styles.risk_token_key('low') == 'low')

print("[7/7] 报告等级显示兼容")
from ui.report_generation_widget import _level_display

check("标准五级直通", _level_display('重大') == '重大' and _level_display('轻微') == '轻微')
check("旧英文键映射", _level_display('high') == '高' and _level_display('low') == '低')
check("未知值兜底", _level_display(None) == '未评估')

print()
print(f"===== RESULT: PASS={PASS} FAIL={FAIL} =====")
if FAILURES:
    print("失败项：")
    for f in FAILURES:
        print(" -", f)
sys.exit(1 if FAIL else 0)
