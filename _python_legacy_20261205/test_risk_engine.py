# -*- coding: utf-8 -*-
"""
P0 风险算法统一 —— 回归验证脚本

验证目标：
1. risk_engine 纯函数计算正确（乘积法 1-25 分制）
2. 与旧 UI 乘积法实现逐组合等价（行为保持）
3. database.py 委托方法与引擎一致
4. load_thresholds：默认值 / 合法配置 / 旧百分制遗留回退 / 防御逻辑
5. 越界输入钳制

运行：python test_risk_engine.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from risk_engine import (
    calculate_risk_score, classify_score, get_risk_level, assess_risk,
    load_thresholds, _parse_threshold,
    DEFAULT_HIGH_THRESHOLD, DEFAULT_MEDIUM_THRESHOLD,
)
from database import DatabaseManager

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


def old_ui_product_method(h, l):
    """旧 risk_analysis_widget._calculate_risk_score（乘积法 >=15/>=6）"""
    score = h * l
    if score >= 15:
        level = 'high'
    elif score >= 6:
        level = 'medium'
    else:
        level = 'low'
    return score, level


print("[1/6] 引擎纯函数：25 种组合得分 = 危害 × 可能性")
for h in range(1, 6):
    for l in range(1, 6):
        check(f"score({h},{l})", calculate_risk_score(h, l) == h * l)
print(f"  -> {PASS} passed so far")

print("[2/6] 行为保持：默认阈值下与旧 UI 乘积法逐组合等价")
for h in range(1, 6):
    for l in range(1, 6):
        old_score, old_level = old_ui_product_method(h, l)
        new_score, new_level = assess_risk(h, l)
        check(f"assess({h},{l})==old", (new_score, new_level) == (old_score, old_level),
              f"new={new_score},{new_level} old={old_score},{old_level}")
print(f"  -> {PASS} passed so far")

print("[3/6] 等级边界：15 高 / 6 中 / 5 低 / 默认参数")
check("15->high", get_risk_level(3, 5) == 'high')
check("16->high", get_risk_level(4, 4) == 'high')
check("12->medium", get_risk_level(4, 3) == 'medium')
check("6->medium", get_risk_level(3, 2) == 'medium')
check("5->low", get_risk_level(5, 1) == 'low')
check("1->low", get_risk_level(1, 1) == 'low')
check("classify 14->low(默认)", classify_score(14) == 'medium')  # 14 分属中风险区间
check("classify 25->high", classify_score(25) == 'high')
check("classify 0->low", classify_score(0) == 'low')

print("[4/6] 越界钳制")
check("clamp(0,9)=5", calculate_risk_score(0, 9) == 5)
check("clamp(-2,-3)=1", calculate_risk_score(-2, -3) == 1)
check("clamp('a','b')=1", calculate_risk_score('a', 'b') == 1)
check("clamp(2.4,3.6)=8", calculate_risk_score(2.4, 3.6) == 8)  # round 后 2*4

print("[5/6] database.py 委托等价")
tmpdir = tempfile.mkdtemp(prefix="dsra_engine_test_")
db = DatabaseManager(db_path=os.path.join(tmpdir, "engine_test.db"))
for h, l in [(1, 1), (3, 2), (4, 3), (5, 5), (2, 5)]:
    db_score = db.calculate_risk_score(h, l)
    db_level = db.get_risk_level(h, l)
    eng_score, eng_level = assess_risk(h, l)
    check(f"db.calc({h},{l})", db_score == eng_score, f"db={db_score} eng={eng_score}")
    check(f"db.level({h},{l})", db_level == eng_level, f"db={db_level} eng={eng_level}")

print("[6/6] load_thresholds 配置读取与防御")
# 空配置 -> 默认
t = load_thresholds(db)
check("empty->default", t == (DEFAULT_HIGH_THRESHOLD, DEFAULT_MEDIUM_THRESHOLD), f"got {t}")
# 合法配置生效
conn = db._get_connection()
conn.execute("INSERT OR REPLACE INTO system_config (config_key, config_value) VALUES ('high_risk_threshold','12')")
conn.execute("INSERT OR REPLACE INTO system_config (config_key, config_value) VALUES ('medium_risk_threshold','5')")
db._close_conn(conn)
t = load_thresholds(db)
check("valid-config", t == (12, 5), f"got {t}")
# 旧百分制遗留值（70/40）回退默认
conn = db._get_connection()
conn.execute("UPDATE system_config SET config_value='70' WHERE config_key='high_risk_threshold'")
conn.execute("UPDATE system_config SET config_value='40' WHERE config_key='medium_risk_threshold'")
db._close_conn(conn)
t = load_thresholds(db)
check("legacy-70/40->default", t == (DEFAULT_HIGH_THRESHOLD, DEFAULT_MEDIUM_THRESHOLD), f"got {t}")
# medium >= high 防御
conn = db._get_connection()
conn.execute("UPDATE system_config SET config_value='10' WHERE config_key='high_risk_threshold'")
conn.execute("UPDATE system_config SET config_value='10' WHERE config_key='medium_risk_threshold'")
db._close_conn(conn)
t = load_thresholds(db)
check("medium>=high guarded", t[1] < t[0], f"got {t}")
# 非法字符串
check("parse 'abc'->None", _parse_threshold('abc') is None)
check("parse '12.4'->12", _parse_threshold('12.4') == 12)
# None 数据库
check("None-db->default", load_thresholds(None) == (DEFAULT_HIGH_THRESHOLD, DEFAULT_MEDIUM_THRESHOLD))

print()
print(f"===== RESULT: PASS={PASS} FAIL={FAIL} =====")
if FAILURES:
    print("FAILED ITEMS:")
    for f in FAILURES:
        print(" -", f)
sys.exit(1 if FAIL else 0)
