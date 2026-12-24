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

v2.1 标准合规改造（GB/T 45577-2025 第 9 章）：
    主评价路径改为标准定性矩阵（9.3 表 4）：
        危害程度 5 级：低/中/较高/高/很高（对应赋值 1-5）
        发生可能性 3 级：低/中/高（对应赋值 1-3）
        风险等级 5 级：重大/高/中/低/轻微安全风险
    乘积法 1-25 分保留为附录 D.3（R=σ×V）量化参考路径。
"""

# ---------- 标准定性评价（GB/T 45577-2025 9.2/9.3） ----------

# 危害程度赋值 → 级别名称（9.2.2 表 2：低/中/较高/高/很高）
HAZARD_LEVEL_NAMES = {1: '低', 2: '中', 3: '较高', 4: '高', 5: '很高'}

# 发生可能性赋值 → 级别名称（9.2.3 表 3：低/中/高）
LIKELIHOOD_LEVEL_NAMES = {1: '低', 2: '中', 3: '高'}

# 标准风险等级（9.3，重大/高/中/低/轻微安全风险）
STANDARD_RISK_LEVELS = ('重大', '高', '中', '低', '轻微')

# 风险评价矩阵（9.3 表 4）：{(可能性赋值, 危害赋值): 等级}
# 列（危害程度）：很高 / 高 / 较高 / 中 / 低
_STANDARD_MATRIX_ROWS = {
    3: ('重大', '重大', '中', '低', '轻微'),   # 可能性：高
    2: ('重大', '高', '低', '低', '轻微'),     # 可能性：中
    1: ('中', '中', '轻微', '轻微', '轻微'),   # 可能性：低
}
STANDARD_RISK_MATRIX = {
    (l, h): level
    for l, levels in _STANDARD_MATRIX_ROWS.items()
    # levels 按"很低→低"列序存储，反序后 h=1 对应'低' … h=5 对应'很高'
    for h, level in zip(range(1, 6), reversed(levels))
}
LIKELIHOOD_MIN_STANDARD, LIKELIHOOD_MAX_STANDARD = 1, 3


def get_hazard_level_name(hazard_level):
    """危害程度赋值（1-5）→ 标准级别名称（低/中/较高/高/很高）"""
    return HAZARD_LEVEL_NAMES.get(_clamp(hazard_level, HAZARD_MIN, HAZARD_MAX), '低')


def get_likelihood_level_name(likelihood):
    """发生可能性赋值（1-3）→ 标准级别名称（低/中/高）"""
    return LIKELIHOOD_LEVEL_NAMES.get(_clamp(likelihood, LIKELIHOOD_MIN_STANDARD, LIKELIHOOD_MAX_STANDARD), '低')


def classify_standard(hazard_level, likelihood):
    """按标准 9.3 表 4 定性矩阵评定风险等级

    Args:
        hazard_level: 危害程度赋值（1-5：低/中/较高/高/很高，越界自动钳制）
        likelihood: 发生可能性赋值（1-3：低/中/高，越界自动钳制）

    Returns:
        str: '重大' / '高' / '中' / '低' / '轻微'
    """
    h = _clamp(hazard_level, HAZARD_MIN, HAZARD_MAX)
    l = _clamp(likelihood, LIKELIHOOD_MIN_STANDARD, LIKELIHOOD_MAX_STANDARD)
    return STANDARD_RISK_MATRIX[(l, h)]


def assess_risk_standard(hazard_level, likelihood):
    """标准定性评价：一步返回 (危害程度名称, 可能性名称, 风险等级)

    Returns:
        tuple: (hazard_name, likelihood_name, standard_level)，
               standard_level ∈ '重大'/'高'/'中'/'低'/'轻微'
    """
    return (
        get_hazard_level_name(hazard_level),
        get_likelihood_level_name(likelihood),
        classify_standard(hazard_level, likelihood),
    )


# ---------- 默认阈值（乘积法 1-25 分制） ----------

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
