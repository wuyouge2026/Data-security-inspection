# -*- coding: utf-8 -*-
"""
P2 黄金样例生成：层次 A 敏感样本扫描（Python 执行 → Go 对等验收）

产出（dsra-go/testdata/golden/）：
1. sensitive_sample.csv —— 精心构造的样本（UTF-8-SIG/BOM、边界用例、中文上下文）
2. sensitive_scan.json  —— Python 版扫描器内部状态（逐模式 hits/行号/脱敏样例/判定）

用 Python 版真实内部逻辑（_PatternScanner + _scan_text_stream）产生黄金样例，
而非人工誊抄 —— 这是防止移植抄写错误的关键防线（P0 验证记录教训 #1）。
"""
import hashlib
import json
import os
import random
import sys

DSRA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
GOLDEN = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "testdata", "golden"))
sys.path.insert(0, DSRA_DIR)

from sensitive_scanner import load_sensitive_patterns, _PatternScanner, _scan_text_stream  # noqa: E402

random.seed(20261109)  # 可复现

ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
ID_CHECK = "10X98765432"


def gen_idcard(ending_x=False):
    """生成校验位合法的 18 位身份证号。"""
    body = [random.randint(1, 9)] + [random.randint(0, 9) for _ in range(16)]
    total = sum(d * w for d, w in zip(body, ID_WEIGHTS))
    check = ID_CHECK[total % 11]
    if ending_x and check != "X":
        # 调整末位权重位使校验码为 X（total % 11 == 2）
        need = 2
        delta = (need - total % 11) % 11
        # 权重[16]=2，调整 body[16]：d*2 mod 11 增量 delta → 遍历 0-9 找解
        for d in range(10):
            t = sum(body[i] * ID_WEIGHTS[i] for i in range(16)) + d * ID_WEIGHTS[16]
            if ID_CHECK[t % 11] == "X":
                body[16] = d
                break
        total = sum(body[i] * ID_WEIGHTS[i] for i in range(17))
        check = ID_CHECK[total % 11]
    return "".join(map(str, body)) + check


def luhn_number(length):
    """生成 Luhn 合法的数字串。"""
    body = [random.randint(1, 9)] + [random.randint(0, 9) for _ in range(length - 2)]
    total, alt = 0, True
    for d in reversed(body):
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    check = (10 - total % 10) % 10
    return "".join(map(str, body)) + str(check)


def non_luhn_digits(length):
    """生成 Luhn 不合法的纯数字串（用于边界反例）。"""
    while True:
        s = "".join(str(random.randint(0, 9)) for _ in range(length))
        if s[0] == "0":
            continue
        total, alt = 0, False
        for ch in reversed(s):
            d = int(ch)
            if alt:
                d *= 2
                if d > 9:
                    d -= 9
            total += d
            alt = not alt
        if total % 10 != 0:
            return s


def build_sample():
    id1 = gen_idcard()
    id2 = gen_idcard(ending_x=True)      # 末位 X 的合法证件
    id3 = gen_idcard()                    # 两侧中文
    id_bad = non_luhn_digits(17) + "9"    # 匹配正则但校验位错误
    mob1, mob2 = "138%08d" % random.randint(0, 99999999), "186%08d" % random.randint(0, 99999999)
    mob_bad = "12345678901"               # 第二位非 3-9
    bank16 = luhn_number(16)
    bank13 = luhn_number(13)
    bank19_bad = non_luhn_digits(19)      # L=19：idcard 不匹配、bankcard 校验失败
    digits20 = non_luhn_digits(20) + "0"  # L=20：贪心回退全失败（无需 luhn 校验）
    x_then_digit = gen_idcard(ending_x=True) + "01"  # X 后紧跟数字 → (?!\d) 失败
    email = "zhang.san@example.com.cn"    # 模式默认停用 → 不应计数

    lines = [
        "序号,姓名,证件号,手机号,银行卡,备注",
        f"1,张三,{id1},{mob1},{bank16},正常行",
        f"2,李四,{id_bad},{mob_bad},,校验位错误行",
        f"3,王五,{id2},,{bank13},末位X证件",
        f"4,赵六,{x_then_digit},,X后紧跟数字应不计",
        "",
        "5,钱七,{0},{1},{2},多命中行".format(id3, mob2, luhn_number(16)),
        f"8,孙八,{digits20},,超长数字串",
        f"9,周九,{bank19_bad},,19位非Luhn",
        f"联系人邮箱 {email} 仅作噪音（模式停用）",
        f"10,吴十,{id1},,重复证件号",
        "中文上下文行：本行不含任何数字串边界命中。",
        "11,郑十一,,{0},,仅手机号".format(mob1),
        f"12,冯十二,{id_bad},{mob1},{bank16},全错组合",
        "",
        "13,陈十三,{id2},,备注含 X12345678901234567 混合",
        f"14,褚十四,{bank13},,13位卡作证件位",
        f"15,卫十五,{id3},{mob2},,尾行",
    ]
    return "\n".join(lines) + "\n", {
        "id1": id1, "id2": id2, "id3": id3, "id_bad": id_bad,
        "mob1": mob1, "mob2": mob2, "mob_bad": mob_bad,
        "bank16": bank16, "bank13": bank13,
    }


def main():
    os.makedirs(GOLDEN, exist_ok=True)
    csv_path = os.path.join(GOLDEN, "sensitive_sample.csv")
    content, tokens = build_sample()
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        f.write(content)  # utf-8-sig 写入 BOM，覆盖 BOM 解码分支

    # Python 版内部逻辑产生黄金样例
    patterns = load_sensitive_patterns(None)
    scanners = [_PatternScanner(p) for p in patterns]
    _scan_text_stream(csv_path, scanners)

    golden_patterns = []
    for s in scanners:
        golden_patterns.append({
            "id": s.spec["id"],
            "name": s.spec["name"],
            "item_code": s.spec.get("item_code", ""),
            "hits": s.hits,
            "first_line": s.first_line,
            "last_line": s.last_line,
            "samples": s.samples,
            "verdict": "partial" if s.hits > 0 else "not_found",
        })

    sha = hashlib.sha256(open(csv_path, "rb").read()).hexdigest()
    golden = {
        "file_sha256": sha,
        "file_name": os.path.basename(csv_path),
        "patterns": golden_patterns,
        "tokens": tokens,
    }
    out = os.path.join(GOLDEN, "sensitive_scan.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(golden, f, ensure_ascii=False, indent=1)

    print("sample csv:", csv_path, os.path.getsize(csv_path), "bytes")
    for p in golden_patterns:
        print(f"  [{p['id']}] hits={p['hits']} lines={p['first_line']}..{p['last_line']} verdict={p['verdict']}")
    print("golden:", out)


if __name__ == "__main__":
    main()
