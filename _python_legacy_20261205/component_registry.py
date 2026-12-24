# -*- coding: utf-8 -*-
"""组件与规则集清单（组件中心，供 UI/报告/自检统一引用）。"""
import os
from typing import Any, Dict, List

COMPONENTS: List[Dict[str, Any]] = [
    {"name": "技术核查规则引擎", "category": "内置", "version": "1.1.0",
     "capability": "配置基线 / 账号口令 / 日志 / SQL 规则核查", "requires_auth": False},
    {"name": "TLS 证书检测", "category": "内置", "version": "1.1.0",
     "capability": "X.509 解析 + 握手文本 + SM2/国密算法识别", "requires_auth": False},
    {"name": "敏感数据扫描", "category": "内置", "version": "1.1.0",
     "capability": "身份证/银行卡/手机号/密钥 + 勒索特征", "requires_auth": False},
    {"name": "层次 B 主动扫描", "category": "内置", "version": "1.1.0",
     "capability": "主机存活 / 端口开放 / 服务指纹 / TLS / Redis 未授权", "requires_auth": True},
    {"name": "存储核查客户端", "category": "内置", "version": "1.0.0",
     "capability": "自研 MySQL/PostgreSQL/Redis 协议：敏感抽样 + 配置现查", "requires_auth": True},
    {"name": "威胁检测引擎", "category": "内置", "version": "1.0.0",
     "capability": "10 类载荷规则 + ATT&CK 标注 + 端口扫描/DDoS/暴力破解窗口", "requires_auth": True},
    {"name": "接口资产画像", "category": "内置", "version": "1.0.0",
     "capability": "路径归一化 / 风险标签 / 分级（接口暴露面）", "requires_auth": True},
    {"name": "抓包解析", "category": "内置", "version": "1.1.0",
     "capability": "pcap/pcapng + TCP 流重组 + 明文敏感/威胁检测", "requires_auth": False},
    {"name": "数据出境分析", "category": "内置", "version": "1.0.0",
     "capability": "连接日志 × CIDR 区域表 + 字段映射 + GeoIP 导入", "requires_auth": False},
    {"name": "备份可用性校验", "category": "内置", "version": "1.0.0",
     "capability": "ZIP/SQLite/GZIP/TAR 完整性 + SQL 截断 + 副本还原", "requires_auth": False},
    {"name": "规则包签名", "category": "治理", "version": "1.0.0",
     "capability": "RSA-SHA256 签名 / 逐文件哈希 / 安装备份与回滚", "requires_auth": False},
    {"name": "取证包", "category": "治理", "version": "1.0.0",
     "capability": "链式哈希 + AES-256 加密 .evi 单文件", "requires_auth": False},
    {"name": "通信矩阵", "category": "治理", "version": "1.0.0",
     "capability": "资产 × 服务 × 接口 × 数据库 关系矩阵导出", "requires_auth": False},
    {"name": "数据库保护诊断", "category": "治理", "version": "1.0.0",
     "capability": "日志模式/主密钥/SQLCipher/备份时效评估与建议", "requires_auth": False},
    {"name": "工具运行时与 CLI", "category": "框架", "version": "1.0.0",
     "capability": "统一结果 schema / 导出 / 单工具报告 / tool_runs 审计", "requires_auth": False},
]


def list_components() -> List[Dict[str, Any]]:
    return [dict(c) for c in COMPONENTS]


def rule_set_rows(rules_dir: str = None) -> List[Dict[str, Any]]:
    """规则集清单（名称/版本/规则数），失败时返回空列表。"""
    rows: List[Dict[str, Any]] = []
    try:
        from tech_check_engine import load_rule_sets, get_rules_dir
        sets = load_rule_sets(rules_dir or get_rules_dir())
    except Exception:
        return rows
    for rs in sets:
        rules = rs.get("rules") or []
        rows.append({
            "name": rs.get("name") or rs.get("rule_set") or "规则集",
            "category": "规则集",
            "version": rs.get("version") or "—",
            "capability": f"{len(rules)} 条规则（{rs.get('check_type') or '通用'}）",
            "requires_auth": False,
        })
    return rows


def rule_file_rows(rules_dir: str = None) -> List[Dict[str, Any]]:
    """非规则集类规则文件（字典/阈值/映射）清单。"""
    base = rules_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
    items = [
        ("弱口令字典", "weak_passwords.txt", "口令字典（可扩展）"),
        ("威胁窗口阈值", "threat_windows.json", "端口扫描/DDoS/暴力破解阈值"),
        ("GeoIP 区域表", "geoip_cidrs.json", "CIDR → 国家/区域"),
        ("日志字段映射", "log_field_maps.json", "防火墙/VPC/WAF/代理模板"),
        ("敏感规则增量", "sensitive_patterns.json", "自定义敏感模式"),
        ("探测路径字典", "probe_paths.json", "Web 敏感路径"),
    ]
    rows = []
    for name, fname, desc in items:
        path = os.path.join(base, fname)
        if not os.path.isfile(path):
            continue
        size = os.path.getsize(path)
        rows.append({"name": name, "category": "规则包", "version": f"{size} B",
                     "capability": desc, "requires_auth": False})
    return rows
