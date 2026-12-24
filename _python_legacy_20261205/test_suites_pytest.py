# -*- coding: utf-8 -*-
"""整改 O7（第一阶段）：pytest 桥接——将既有脚本式套件纳入 pytest/CI 收集。

既有 11 个套件为独立脚本（模块级 sys.exit，pytest 直收会 INTERNALERROR），
本文件以子进程隔离方式运行它们并断言退出码，使 `pytest` 一条命令即可完成
全量回归；后续逐套件原生 pytest 化后再替换对应条目。

2026-11-13：纳入 4 个此前未桥接的独立验收套件（test_optimizations /
test_db_probe / test_port_features / test_tool_standalone）与 GUI 无头
冒烟（test_gui_smoke），共 16 条目，`pytest test_suites_pytest.py -v`
即一条命令全量回归。

注意：GUI 冒烟依赖 PyQt6 offscreen 与模态框自动应答策略，详见
test_gui_smoke.py 模块 docstring；其余套件均使用 tempfile 隔离。

运行：pytest test_suites_pytest.py -v
"""

import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.abspath(__file__))

SUITES = [
    "test_risk_engine.py",
    "test_tech_check.py",
    "test_p1_features.py",
    "test_p2_features.py",
    "test_p3_features.py",
    "test_report_export.py",
    "test_standard_alignment.py",
    "test_target_levels.py",
    "test_audit_fixes.py",
    "test_gap_features.py",
    "test_depth_features.py",
    # 2026-11-13: 纳入 4 个独立验收套件 + GUI 冒烟，一条命令全量回归
    "test_optimizations.py",
    "test_db_probe.py",
    "test_port_features.py",
    "test_tool_standalone.py",
    "test_gui_smoke.py",
]


@pytest.mark.parametrize("suite", SUITES)
def test_script_suite(suite):
    """以子进程运行既有脚本式套件，退出码 0 = 全通过"""
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, suite)],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    detail = (proc.stdout or "")[-500:] + (proc.stderr or "")[-500:]
    assert proc.returncode == 0, f"{suite} 退出码 {proc.returncode}\n{detail}"
