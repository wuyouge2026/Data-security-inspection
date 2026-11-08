"""
风险计算引擎 —— 全项目唯一的风险等级评定实现（P0 统一）

统一口径（2026-11-08 决策）：
    风险得分 = 危害程度 × 发生可能性 （乘积法，1-25 分制）
    等级判定：得分 >= 高风险阈值 → 'high'；>= 中风险阈值 → 'medium'；否则 'low'

选择乘积法（行为保持型统一）的依据：
    1. 生产库 risk_analysis 历史数据（分值 3-25）全部为乘积法口径；
    2. 风险分析界面（列表计算/单元格联动/保存）此前实际使用乘积法；
    3. database.py 中旧的"平均法"实现 ((h+l)/2*20, 70/40 阈值) 无任何调用者，
       已改为委托本引擎。

等级阈值可在"系统配置 → 风险等级阈值配置"中调整，保存于 system_config 表；
未配置或存在旧百分制遗留值（超出 1-25 分制）时自动回退默认阈值。
"""

# ---------- 默认阈值（乘积法 1-25 分制） ----------
DEFAULT_HIGH_THRESHOLD = 15      # 得分 >= 15 判定为高风险
DEFAULT_MEDIUM_THRESHOLD = 6     # 得分 >= 6 判定为中风险，其余为低风险

HAZARD_MIN, HAZARD_MAX = 1, 5
LIKELIHOOD_MIN, LIKELIHOOD_MAX = 1, 5
SCORE_MIN = HAZARD_MIN * LIKELIHOOD_MIN    # 1
SCORE_MAX = HAZARD_MAX * LIKELIHOOD_MAX    # 25


def _clamp(value, lo, hi):
    """将数值钳制到 [lo, hi] 区间；非数值输入返回下界"""
    try:
        v = int(round(float(value)))
    except (TypeError, ValueError):
        return lo
    if v < lo:
        return lo
    if v > hi:
        return hi
    return v


def calculate_risk_score(hazard_level, likelihood):
    """计算风险得分：危害程度 × 发生可能性（1-25 分制）

    Args:
        hazard_level: 危害程度（1-5，越界自动钳制）
        likelihood: 发生可能性（1-5，越界自动钳制）

    Returns:
        int: 风险得分（1-25）
    """
    h = _clamp(hazard_level, HAZARD_MIN, HAZARD_MAX)
    l = _clamp(likelihood, LIKELIHOOD_MIN, LIKELIHOOD_MAX)
    return h * l


def classify_score(score, high_threshold=None, medium_threshold=None):
    """按阈值划分风险等级

    Args:
        score: 风险得分
        high_threshold: 高风险阈值（None 时使用默认值）
        medium_threshold: 中风险阈值（None 时使用默认值）

    Returns:
        str: 'high' / 'medium' / 'low'
    """
    high_t = DEFAULT_HIGH_THRESHOLD if high_threshold is None else high_threshold
    medium_t = DEFAULT_MEDIUM_THRESHOLD if medium_threshold is None else medium_threshold
    if score >= high_t:
        return 'high'
    if score >= medium_t:
        return 'medium'
    return 'low'


def get_risk_level(hazard_level, likelihood, high_threshold=None, medium_threshold=None):
    """评定风险等级（乘积法）

    Args:
        hazard_level: 危害程度（1-5）
        likelihood: 发生可能性（1-5）
        high_threshold: 高风险阈值（None 时使用默认值）
        medium_threshold: 中风险阈值（None 时使用默认值）

    Returns:
        str: 'high' / 'medium' / 'low'
    """
    score = calculate_risk_score(hazard_level, likelihood)
    return classify_score(score, high_threshold, medium_threshold)


def assess_risk(hazard_level, likelihood, high_threshold=None, medium_threshold=None):
    """一步返回 (得分, 等级)，供 UI 与数据层统一调用

    Returns:
        tuple: (score, level)，score 为 int(1-25)，level 为 'high'/'medium'/'low'
    """
    score = calculate_risk_score(hazard_level, likelihood)
    level = classify_score(score, high_threshold, medium_threshold)
    return score, level


def _parse_threshold(raw_value):
    """解析配置中的阈值字符串；非法或超出 1-25 分制（旧百分制遗留值）返回 None"""
    try:
        v = int(round(float(raw_value)))
    except (TypeError, ValueError):
        return None
    if v < SCORE_MIN or v > SCORE_MAX:
        return None
    return v


def load_thresholds(db_manager=None):
    """从 system_config 读取已保存的风险等级阈值

    Args:
        db_manager: DatabaseManager 实例；None 或读取失败时返回默认阈值

    Returns:
        tuple: (high_threshold, medium_threshold)
    """
    high, medium = DEFAULT_HIGH_THRESHOLD, DEFAULT_MEDIUM_THRESHOLD
    if db_manager is None:
        return high, medium

    try:
        conn = db_manager._get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT config_key, config_value FROM system_config "
                "WHERE config_key IN ('high_risk_threshold', 'medium_risk_threshold')"
            )
            rows = {r['config_key']: r['config_value'] for r in cursor.fetchall()}
        finally:
            db_manager._close_conn(conn)
    except Exception:
        return high, medium

    parsed_high = _parse_threshold(rows.get('high_risk_threshold'))
    parsed_medium = _parse_threshold(rows.get('medium_risk_threshold'))
    if parsed_high is not None:
        high = parsed_high
    if parsed_medium is not None:
        medium = parsed_medium
    # 防御：中风险阈值不得高于或等于高风险阈值
    if medium >= high:
        medium = DEFAULT_MEDIUM_THRESHOLD if high == DEFAULT_HIGH_THRESHOLD else high - 1
    return high, medium
