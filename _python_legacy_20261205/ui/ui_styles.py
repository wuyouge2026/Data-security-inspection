# -*- coding: utf-8 -*-
"""
DSRA v2.1 统一设计系统 —— 「静水蓝 · Slate」（风格对齐 dsra-go 前端）

设计事实源：.project/design/DESIGN.md（与本项目设计系统文档一一对应）
风格基准：奇安信官网 qianxin.com（主色 #0032B4、白色侧边栏、浅色画布 #F2F4F8）；布局基准 dsra-go Layout.vue

设计原则：
1. 单一事实源：颜色 / 字体 / 间距 / 圆角全部由本文件的令牌定义，页面代码不得硬编码十六进制色值。
2. 兼容层：保留 v1 的全部公开名称（COLORS / FONTS / SPACING / 各 *_STYLE 常量与 getter），
   仅更新取值，保证既有页面无需改动即可获得新视觉。
3. 全局 QSS 只约束"未显式设置样式"的控件；页面内联样式（引用本文件令牌）优先级更高。
4. Qt QSS 不支持 box-shadow，层级感通过 1px 边框 + 画布/表面色差实现。

令牌体系：
- COLORS       颜色令牌（品牌 / 语义 / 中性 / 侧边栏 / 风险等级）
- TYPOGRAPHY   字体令牌（字族 / 字号 / 行高）
- RADIUS       圆角令牌
- SPACING      间距令牌
- RISK_COLORS  风险等级语义组合（前景 / 背景 / 边框 / 图表填充）
"""

# ==================== 颜色令牌 ====================

COLORS = {
    # ---- 品牌主色（奇安信蓝：对齐 qianxin.com 官网主色 #0032B4 家族）----
    'primary': '#0032B4',
    'primary_hover': '#002B9B',
    'primary_pressed': '#002585',
    'primary_dark': '#002B9B',          # v1 兼容键：主色深阶
    'primary_light': '#D9E2F7',         # 主色 88% 白派生（表格选中/菜单悬停，官网无浅蓝底）
    'primary_lighter': '#EFF3FF',       # 主色 94% 白派生（导航选中/徽章底/输入焦点）
    'primary_bright': '#2550DC',        # 官网亮端变体（登录页渐变终点）

    # ---- 功能色（语义）----
    # success 取深阶值保证白字对比度 ≥ 4.5:1（AA）
    'success': '#047857',
    'success_hover': '#065F46',
    'success_light': '#ECFDF5',
    'danger': '#DC2626',
    'danger_hover': '#B91C1C',
    'danger_light': '#FEF2F2',
    'warning': '#D97706',
    'warning_hover': '#B45309',
    'warning_light': '#FFFBEB',
    'info': '#1F85DF',                  # 官网信息亮蓝（仅图形元素，正文不达标）
    'info_light': '#E6F1FB',
    'accent': '#FFCD00',                # 官网品牌黄（图表/第三强调填充）
    'accent_light': '#FFF7DB',

    # ---- 侧边栏（浅色导航，对齐官网白底头部；键名保留 v1 兼容）----
    'dark': '#FFFFFF',                  # v1 兼容键：侧边栏底色（白色）
    'dark_light': '#F2F4F8',            # v1 兼容键：侧边栏悬停/分层
    'dark_border': '#E0E0E1',
    'sidebar_text': '#4E4E4E',
    'sidebar_muted': '#ADADAD',

    # ---- 中性色（奇安信官网纯灰系）----
    'gray': '#ADADAD',
    'gray_light': '#C9CDD1',
    'light': '#F2F4F8',
    'subtle': '#F7F8FA',
    'white': '#FFFFFF',
    'bg': '#F2F4F8',                    # 画布底色（官网 #F2F4F8）

    # ---- 文字色（官网 #1D1D1D/#4E4E4E/#ADADAD 三级）----
    'text_primary': '#1D1D1D',
    'text_secondary': '#4E4E4E',
    'text_muted': '#ADADAD',
    'text_light': '#F7F8FA',            # 深色底上的文字

    # ---- 边框与交互态 ----
    'border': '#E0E0E1',
    'border_strong': '#C9CDD1',
    'hover_bg': '#EFF3FF',              # v1 兼容键：浅蓝悬停底
}

# ==================== 风险等级语义色 ====================
# 与 config.RISK_LEVELS 的等级口径一致（high / medium / low）。
# fg 用于文字与图表描边，bg 用于徽章底色，chart 用于柱图 / 饼图填充。

RISK_COLORS = {
    # 标准五级风险等级（GB/T 45577-2025 9.3）：重大/高/中/低/轻微
    # fg 为深阶色，保证徽章文字在浅底上的对比度 ≥ WCAG AA（4.5:1）；chart 用于图表填充
    'critical': {'fg': '#7F1D1D', 'bg': '#FECACA', 'border': '#FCA5A5', 'chart': '#B91C1C'},  # 重大
    'high':     {'fg': '#B91C1C', 'bg': '#FEE2E2', 'border': '#FECACA', 'chart': '#EF4444'},  # 高
    'medium':   {'fg': '#92400E', 'bg': '#FEF3C7', 'border': '#FDE68A', 'chart': '#F59E0B'},  # 中
    'low':      {'fg': '#047857', 'bg': '#D1FAE5', 'border': '#A7F3D0', 'chart': '#10B981'},  # 低
    'minor':    {'fg': '#4E4E4E', 'bg': '#F2F4F8', 'border': '#E0E0E1', 'chart': '#ADADAD'},  # 轻微
    'none':     {'fg': '#4E4E4E', 'bg': '#F2F4F8', 'border': '#E0E0E1', 'chart': '#ADADAD'},  # 未评估
}

# 中文等级名 / 旧英文键 → 色板令牌键
_LEVEL_TOKEN_KEYS = {
    '重大': 'critical', '高': 'high', '中': 'medium', '低': 'low', '轻微': 'minor',
    'critical': 'critical', 'high': 'high', 'medium': 'medium', 'low': 'low', 'minor': 'minor',
}


def risk_token_key(level):
    """将等级名（中文五级或旧英文键）映射为 RISK_COLORS 令牌键。"""
    return _LEVEL_TOKEN_KEYS.get(level, 'none')


def risk_badge_style(level, font_size=13, bold=True):
    """风险等级徽章样式（前景 / 背景配对，保证可读性）。

    Args:
        level: 标准 5 级中文名（重大/高/中/低/轻微）或旧英文键（high/medium/low）；
               其他视为未评估
        font_size: 字号（px）
        bold: 是否加粗

    Returns:
        str: 可直接用于 setStyleSheet 的 QSS 片段
    """
    rc = RISK_COLORS.get(risk_token_key(level), RISK_COLORS['none'])
    weight = 'bold' if bold else 'normal'
    return (
        f"color: {rc['fg']}; background-color: {rc['bg']}; "
        f"border: 1px solid {rc['border']}; border-radius: 6px; "
        f"font-size: {font_size}px; font-weight: {weight}; padding: 3px 10px;"
    )


# ==================== 字体令牌 ====================

FONT_FAMILY_QSS = (
    '"Microsoft YaHei UI", "Microsoft YaHei", "HarmonyOS Sans SC", '
    '"Source Han Sans SC", "PingFang SC", sans-serif'
)

TYPOGRAPHY = {
    'family': 'Microsoft YaHei UI / Microsoft YaHei（回退 HarmonyOS Sans SC / Source Han Sans SC）',
    'display': {'size': 18, 'weight': 'bold'},    # 窗口标题 / 登录标题
    'title': {'size': 16, 'weight': 'bold'},      # 页面标题
    'section': {'size': 14, 'weight': 'bold'},    # 卡片 / 分组标题
    'body': {'size': 13, 'weight': 'normal'},     # 正文 / 表单
    'small': {'size': 12, 'weight': 'normal'},    # 辅助说明
    'caption': {'size': 11, 'weight': 'normal'},  # 状态栏 / 角标
    'line_height': 1.6,
}

# v1 兼容键：保持 FONTS 字典结构，仅更新字号口径
FONTS = {
    'title': 'Microsoft YaHei, 16px, bold',
    'section': 'Microsoft YaHei, 14px, bold',
    'normal': 'Microsoft YaHei, 13px',
    'small': 'Microsoft YaHei, 12px',
    'tiny': 'Microsoft YaHei, 11px',
}

# ==================== 间距令牌 ====================

SPACING = {
    'xs': 4,
    'sm': 8,
    'md': 12,
    'lg': 16,
    'xl': 24,
}

# ==================== 控件统一规格 ====================
# 标准控件总高 36px = 内容 24px + 垂直内边距 5px×2 + 边框 1px×2；
# 所有控件字号统一 13px；圆角统一 6px；紧凑变体仅用于表格内嵌小按钮。
CONTROL = {
    'height': 36,       # 标准控件总高（px）
    'height_sm': 26,    # 紧凑变体总高（表格内嵌小按钮）
    'font': 13,         # 控件字号（px）
    'font_sm': 12,      # 紧凑变体字号（px）
    'pad_v': 5,         # 输入类垂直内边距
    'pad_h': 12,        # 水平内边距
}

# ==================== 圆角令牌 ====================

RADIUS = {
    'sm': 4,     # 小型控件（进度条 / 滚动条）
    'md': 6,     # 按钮 / 输入框 / 徽章
    'lg': 8,     # 卡片 / 分组框 / 表格容器
    'xl': 12,    # 对话框 / 弹层 / 登录卡片
}


def radius(name):
    """按令牌名取圆角像素值。"""
    return RADIUS.get(name, RADIUS['md'])


# ==================== 组件样式 ====================

# 顶部标题栏（v1 兼容：深色顶栏，现主窗口已改为浅色页头，此样式保留备用）
HEADER_STYLE = f"""
    QWidget {{
        background-color: {COLORS['dark']};
        color: {COLORS['text_light']};
    }}
"""

# 左侧导航栏（v1 兼容常量；主窗口导航列表使用 get_nav_stylesheet()）
NAV_STYLE = f"""
    QWidget {{
        background-color: {COLORS['dark']};
    }}
    QPushButton {{
        text-align: left;
        padding: 11px 16px;
        border: none;
        color: {COLORS['sidebar_text']};
        font-size: 13px;
    }}
    QPushButton:hover {{
        background-color: {COLORS['dark_light']};
    }}
"""

# 页面容器（卡片）
PAGE_STYLE = f"""
    background-color: {COLORS['white']};
    border: 1px solid {COLORS['border']};
    border-radius: {RADIUS['lg']}px;
"""

# 页面标题（标题下 2px 主色短线）
PAGE_TITLE_STYLE = f"""
    color: {COLORS['text_primary']};
    border-bottom: 2px solid {COLORS['primary']};
    padding-bottom: 10px;
    font-weight: bold;
    font-size: 16px;
"""

# 表单分组（卡片化分组框）
_GROUP_BODY = (
    f"QGroupBox {{ font-weight: bold; font-size: 13px; "
    f"color: {COLORS['text_primary']}; "
    f"background-color: {COLORS['white']}; "
    f"border: 1px solid {COLORS['border']}; "
    f"border-radius: {RADIUS['lg']}px; "
    f"margin-top: 12px; padding-top: 14px; }}"
)
_GROUP_TITLE = f"""
    QGroupBox::title {{
        subcontrol-origin: margin;
        subcontrol-position: top left;
        left: 12px;
        padding: 0 5px;
        background-color: {COLORS['white']};
    }}
"""

# 表单分组（卡片化分组框；全部分组框共用同一几何规格）
GROUP_STYLE = _GROUP_BODY + _GROUP_TITLE


def group_accent_style(accent_color):
    """带左侧 3px 语义色强调条的分组框（几何规格与 GROUP_STYLE 完全一致）。"""
    body = _GROUP_BODY.replace(
        f"border: 1px solid {COLORS['border']}; ",
        f"border: 1px solid {COLORS['border']}; "
        f"border-left: 3px solid {accent_color}; ",
    )
    return body + _GROUP_TITLE

# ---- 输入控件族共享几何（保证四类框完全同规格）----
def _input_geometry(min_h=24):
    """输入控件族共享几何片段；总高 = min_h + 垂直内边距 5×2 + 边框 1×2。
    标准控件 min_h=24 → 总高 36px；带上下调节按钮的
    日期/数值框（按钮区多占 3px）用 min_h=21 补偿 → 同样总高 36px。"""
    return (
        f"padding: {CONTROL['pad_v']}px {CONTROL['pad_h']}px; "
        f"border: 1px solid {COLORS['border_strong']}; "
        f"border-radius: {RADIUS['md']}px; "
        f"font-size: {CONTROL['font']}px; "
        f"min-height: {min_h}px; "
        f"background-color: {COLORS['white']}; "
        f"selection-background-color: {COLORS['primary']}; "
        f"selection-color: {COLORS['white']};"
    )

_INPUT_GEOMETRY = _input_geometry(24)
_INPUT_FOCUS = (
    f"border: 1px solid {COLORS['primary']}; "
    f"background-color: {COLORS['primary_lighter']};"
)

# 单行输入框（总高 36px）
LINE_EDIT_STYLE = f"""
    QLineEdit {{ {_INPUT_GEOMETRY} }}
    QLineEdit:focus {{ {_INPUT_FOCUS} }}
    QLineEdit:hover {{
        border: 1px solid {COLORS['primary']};
    }}
    QLineEdit:disabled {{
        background-color: {COLORS['light']};
        color: {COLORS['text_muted']};
    }}
"""

# 多行输入框（同字号/圆角/边框，高度按内容）
TEXT_EDIT_STYLE = f"""
    QTextEdit {{
        padding: 8px 12px;
        border: 1px solid {COLORS['border_strong']};
        border-radius: {RADIUS['md']}px;
        font-size: {CONTROL['font']}px;
        background-color: {COLORS['white']};
        selection-background-color: {COLORS['primary']};
        selection-color: {COLORS['white']};
    }}
    QTextEdit:focus {{ {_INPUT_FOCUS} }}
"""

# 下拉框（总高 36px）
COMBO_STYLE = f"""
    QComboBox {{ {_INPUT_GEOMETRY} }}
    QComboBox:focus {{ {_INPUT_FOCUS} }}
    QComboBox::drop-down {{
        border: none;
        width: 30px;
    }}
    QComboBox QAbstractItemView {{
        border: 1px solid {COLORS['border']};
        border-radius: {RADIUS['sm']}px;
        background-color: {COLORS['white']};
        selection-background-color: {COLORS['primary_light']};
        selection-color: {COLORS['primary_pressed']};
        outline: none;
    }}
"""

# 日期选择器（总高 36px；上下按钮区多占 3px，内容高度补偿）
DATE_EDIT_STYLE = f"""
    QDateEdit {{ {_input_geometry(21)} }}
    QDateEdit:focus {{ {_INPUT_FOCUS} }}
    QDateEdit::drop-down {{
        border: none;
        width: 30px;
    }}
"""

# 数值框（总高 36px；上下按钮区多占 3px，内容高度补偿）
SPINBOX_STYLE = f"""
    QSpinBox, QDoubleSpinBox {{ {_input_geometry(21)} }}
    QSpinBox:focus, QDoubleSpinBox:focus {{ {_INPUT_FOCUS} }}
    QSpinBox:hover, QDoubleSpinBox:hover {{
        border: 1px solid {COLORS['primary']};
    }}
    QSpinBox::up-button, QSpinBox::down-button,
    QDoubleSpinBox::up-button, QDoubleSpinBox::down-button {{
        border: none;
        background-color: transparent;
        width: 18px;
    }}
    QSpinBox::up-button:hover, QSpinBox::down-button:hover,
    QDoubleSpinBox::up-button:hover, QDoubleSpinBox::down-button:hover {{
        background-color: {COLORS['hover_bg']};
        border-radius: {RADIUS['sm']}px;
    }}
"""

def get_spinbox_style():
    """获取数值框样式"""
    return SPINBOX_STYLE

# 主按钮（实心主色；总高 36px = 内容 24 + 垂直内边距 6×2）
BUTTON_PRIMARY_STYLE = f"""
    QPushButton {{
        background-color: {COLORS['primary']};
        color: {COLORS['white']};
        border: none;
        padding: 6px 24px;
        border-radius: {RADIUS['md']}px;
        font-size: {CONTROL['font']}px;
        font-weight: bold;
        min-height: 24px;
    }}
    QPushButton:hover {{
        background-color: {COLORS['primary_hover']};
    }}
    QPushButton:pressed {{
        background-color: {COLORS['primary_pressed']};
    }}
    QPushButton:disabled {{
        background-color: {COLORS['gray_light']};
        color: {COLORS['white']};
    }}
"""

# 次要按钮（描边中性；总高 36px = 内容 22 + 垂直内边距 6×2 + 边框 2）
BUTTON_SECONDARY_STYLE = f"""
    QPushButton {{
        background-color: {COLORS['white']};
        color: {COLORS['text_secondary']};
        border: 1px solid {COLORS['border_strong']};
        padding: 6px 18px;
        border-radius: {RADIUS['md']}px;
        font-size: {CONTROL['font']}px;
        min-height: 22px;
    }}
    QPushButton:hover {{
        background-color: {COLORS['hover_bg']};
        color: {COLORS['primary_pressed']};
        border-color: {COLORS['primary']};
    }}
    QPushButton:pressed {{
        background-color: {COLORS['primary_light']};
    }}
    QPushButton:disabled {{
        color: {COLORS['text_muted']};
        background-color: {COLORS['subtle']};
    }}
"""

# 成功按钮（正向操作：新建 / 保存类；总高 36px）
BUTTON_SUCCESS_STYLE = f"""
    QPushButton {{
        background-color: {COLORS['success']};
        color: {COLORS['white']};
        border: none;
        padding: 6px 18px;
        border-radius: {RADIUS['md']}px;
        font-size: {CONTROL['font']}px;
        min-height: 24px;
    }}
    QPushButton:hover {{
        background-color: {COLORS['success_hover']};
    }}
    QPushButton:pressed {{
        background-color: {COLORS['success_hover']};
    }}
    QPushButton:disabled {{
        background-color: {COLORS['gray_light']};
        color: {COLORS['white']};
    }}
"""

# 危险按钮（删除 / 不可逆操作；总高 36px）
BUTTON_DANGER_STYLE = f"""
    QPushButton {{
        background-color: {COLORS['danger']};
        color: {COLORS['white']};
        border: none;
        padding: 6px 18px;
        border-radius: {RADIUS['md']}px;
        font-size: {CONTROL['font']}px;
        min-height: 24px;
    }}
    QPushButton:hover {{
        background-color: {COLORS['danger_hover']};
    }}
    QPushButton:pressed {{
        background-color: {COLORS['danger_hover']};
    }}
    QPushButton:disabled {{
        background-color: {COLORS['gray_light']};
        color: {COLORS['white']};
    }}
"""

# 紧凑按钮（表格内嵌小按钮；总高 26px）
BUTTON_COMPACT_STYLE = f"""
    QPushButton {{
        border: none;
        padding: 4px 10px;
        border-radius: {RADIUS['sm']}px;
        font-size: {CONTROL['font_sm']}px;
        min-height: 16px;
    }}
"""

def button_compact_style(bg, hover):
    """生成表格内嵌紧凑按钮样式（统一 26px 高 / 12px 字号）。"""
    return (
        f"QPushButton {{ background-color: {bg}; color: {COLORS['white']}; "
        f"border: none; padding: 4px 10px; border-radius: {RADIUS['sm']}px; "
        f"font-size: {CONTROL['font_sm']}px; min-height: 16px; }} "
        f"QPushButton:hover {{ background-color: {hover}; }}"
    )

# 表格（浅色表头 + 行悬停 + 主色浅底选中）
TABLE_STYLE = f"""
    QTableWidget {{
        border: 1px solid {COLORS['border']};
        border-radius: {RADIUS['sm']}px;
        gridline-color: {COLORS['border']};
        background-color: {COLORS['white']};
        selection-background-color: {COLORS['primary_light']};
        selection-color: {COLORS['primary_pressed']};
    }}
    QTableWidget::item {{
        padding: 6px;
    }}
    QTableWidget::item:selected {{
        background-color: {COLORS['primary_light']};
        color: {COLORS['primary_pressed']};
    }}
    QTableWidget::item:hover {{
        background-color: {COLORS['light']};
    }}
    QHeaderView::section {{
        background-color: {COLORS['subtle']};
        color: {COLORS['text_secondary']};
        padding: 8px 10px;
        border: none;
        border-bottom: 1px solid {COLORS['border']};
        border-right: 1px solid {COLORS['border']};
        font-weight: bold;
        font-size: 12px;
    }}
"""

# 选项卡（下划线式）
TAB_STYLE = f"""
    QTabWidget::pane {{
        border: 1px solid {COLORS['border']};
        border-radius: {RADIUS['sm']}px;
        background-color: {COLORS['white']};
        top: -1px;
    }}
    QTabBar::tab {{
        padding: 8px 18px;
        background-color: transparent;
        color: {COLORS['text_secondary']};
        border: none;
        border-bottom: 2px solid transparent;
        margin-right: 4px;
    }}
    QTabBar::tab:selected {{
        color: {COLORS['primary']};
        border-bottom: 2px solid {COLORS['primary']};
        font-weight: bold;
    }}
    QTabBar::tab:hover {{
        color: {COLORS['primary_pressed']};
    }}
"""

# 滚动区 / 滚动条（细款）
SCROLL_STYLE = f"""
    QScrollArea {{
        border: none;
        background-color: transparent;
    }}
    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 2px;
    }}
    QScrollBar::handle:vertical {{
        background-color: {COLORS['gray_light']};
        border-radius: {RADIUS['sm']}px;
        min-height: 30px;
    }}
    QScrollBar::handle:vertical:hover {{
        background-color: {COLORS['gray']};
    }}
    QScrollBar:horizontal {{
        background: transparent;
        height: 8px;
        margin: 2px;
    }}
    QScrollBar::handle:horizontal {{
        background-color: {COLORS['gray_light']};
        border-radius: {RADIUS['sm']}px;
        min-width: 30px;
    }}
    QScrollBar::handle:horizontal:hover {{
        background-color: {COLORS['gray']};
    }}
    QScrollBar::add-line, QScrollBar::sub-line {{
        height: 0;
        width: 0;
    }}
    QScrollBar::add-page, QScrollBar::sub-page {{
        background: transparent;
    }}
"""

# 提示标签（弱化文字，保持 AA 可读对比度）
HINT_STYLE = f"""
    color: {COLORS['text_secondary']};
    font-size: 12px;
    padding: 8px 10px;
"""

# 信息提示（浅蓝信息条）
INFO_STYLE = f"""
    color: {COLORS['info']};
    font-size: 12px;
    padding: 10px;
    background-color: {COLORS['info_light']};
    border: 1px solid #BAE6FD;
    border-radius: {RADIUS['md']}px;
"""

# 底部操作栏（右对齐动作区，与主窗口页头同色系）
ACTION_BAR_STYLE = f"""
    background-color: {COLORS['white']};
    border-top: 1px solid {COLORS['border']};
    padding: 12px 16px;
"""


# ==================== 辅助函数 ====================

def apply_style(widget, style):
    """应用样式"""
    widget.setStyleSheet(style)


def get_line_edit_style():
    """获取输入框样式"""
    return LINE_EDIT_STYLE


def get_text_edit_style():
    """获取多行文本框样式"""
    return TEXT_EDIT_STYLE


def get_combo_style():
    """获取下拉框样式"""
    return COMBO_STYLE


def get_date_edit_style():
    """获取日期选择器样式"""
    return DATE_EDIT_STYLE


def get_button_primary_style():
    """获取主按钮样式"""
    return BUTTON_PRIMARY_STYLE


def get_button_secondary_style():
    """获取次要按钮样式"""
    return BUTTON_SECONDARY_STYLE


def get_button_success_style():
    """获取成功按钮样式"""
    return BUTTON_SUCCESS_STYLE


def get_button_danger_style():
    """获取危险按钮样式"""
    return BUTTON_DANGER_STYLE


def get_table_style():
    """获取表格样式"""
    return TABLE_STYLE


def get_group_style():
    """获取分组框样式"""
    return GROUP_STYLE


def get_tab_style():
    """获取选项卡样式"""
    return TAB_STYLE


def get_scroll_style():
    """获取滚动条样式"""
    return SCROLL_STYLE


def get_header_style():
    """获取标题栏样式"""
    return HEADER_STYLE


def get_nav_style():
    """获取导航栏样式"""
    return NAV_STYLE


def get_page_style():
    """获取页面容器样式"""
    return PAGE_STYLE


def get_page_title_style():
    """获取页面标题样式"""
    return PAGE_TITLE_STYLE


def get_hint_style():
    """获取提示样式"""
    return HINT_STYLE


def get_info_style():
    """获取信息提示样式"""
    return INFO_STYLE


def get_action_bar_style():
    """获取底部操作栏样式"""
    return ACTION_BAR_STYLE


# ==================== 应用级全局样式 ====================

def get_app_stylesheet():
    """应用级全局样式表。

    设计原则：
    - 只统一"未显式设置样式"的控件外观；各模块通过 setStyleSheet 设置的
      内联样式（应引用本文件令牌）优先级更高。
    - 输入控件族统一 1px 边框 + 6px 圆角 + 主色焦点（不改变边框宽度，避免布局抖动）；
      按钮含悬停 / 按下 / 禁用三态；表格 / 菜单 / 选项卡 / 滚动条 / 工具提示统一质感。
    """
    C = COLORS
    R = RADIUS
    return f"""
* {{
    font-family: {FONT_FAMILY_QSS};
}}
QWidget {{
    color: {C['text_primary']};
    font-size: 13px;
}}
QMainWindow, QDialog {{
    background-color: {C['bg']};
}}
QLabel {{
    background: transparent;
}}

/* ---------- 输入控件族（统一规格：总高 36px / 字号 13px / 圆角 6px）---------- */
QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QDateEdit, QTimeEdit,
QDateTimeEdit, QSpinBox, QDoubleSpinBox {{
    padding: {CONTROL['pad_v']}px {CONTROL['pad_h']}px;
    border: 1px solid {C['border_strong']};
    border-radius: {R['md']}px;
    font-size: {CONTROL['font']}px;
    min-height: 24px;
    background-color: {C['white']};
    selection-background-color: {C['primary']};
    selection-color: {C['white']};
}}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus,
QDateEdit:focus, QTimeEdit:focus, QDateTimeEdit:focus, QSpinBox:focus,
QDoubleSpinBox:focus {{
    border: 1px solid {C['primary']};
    background-color: {C['primary_lighter']};
}}
QLineEdit:hover, QTextEdit:hover, QPlainTextEdit:hover, QComboBox:hover,
QDateEdit:hover, QSpinBox:hover, QDoubleSpinBox:hover {{
    border: 1px solid {C['primary']};
}}
QLineEdit:disabled, QTextEdit:disabled, QPlainTextEdit:disabled,
QComboBox:disabled, QDateEdit:disabled, QSpinBox:disabled,
QDoubleSpinBox:disabled {{
    background-color: {C['light']};
    color: {C['text_muted']};
}}
QDateEdit, QTimeEdit, QDateTimeEdit, QSpinBox, QDoubleSpinBox {{
    min-height: 21px;
}}
QComboBox::drop-down {{
    border: none;
    width: 24px;
}}
QComboBox::down-arrow {{
    border-left: 4px solid transparent;
    border-right: 4px solid transparent;
    border-top: 5px solid {C['gray']};
    width: 0px;
    height: 0px;
    margin-right: 8px;
}}
QComboBox QAbstractItemView {{
    border: 1px solid {C['border']};
    border-radius: {R['sm']}px;
    background-color: {C['white']};
    selection-background-color: {C['primary_light']};
    selection-color: {C['primary_pressed']};
    outline: none;
}}
QDateEdit::drop-down {{
    border: none;
    width: 24px;
}}

/* ---------- 按钮（基础三态，未指定风格时使用中性描边；总高 36px / 字号 13px）---------- */
QPushButton {{
    background-color: {C['white']};
    color: {C['text_secondary']};
    border: 1px solid {C['border_strong']};
    border-radius: {R['md']}px;
    padding: 6px 16px;
    font-size: {CONTROL['font']}px;
    min-height: 22px;
}}
QPushButton:hover {{
    background-color: {C['hover_bg']};
    color: {C['primary_pressed']};
    border-color: {C['primary']};
}}
QPushButton:pressed {{
    background-color: {C['primary_light']};
}}
QPushButton:disabled {{
    color: {C['text_muted']};
    background-color: {C['subtle']};
    border-color: {C['border']};
}}
QToolButton {{
    background-color: transparent;
    color: {C['text_secondary']};
    border: none;
    border-radius: {R['md']}px;
    padding: 6px 12px;
}}
QToolButton:hover {{
    background-color: {C['hover_bg']};
    color: {C['primary_pressed']};
}}

/* ---------- 列表 / 树 ---------- */
QListWidget, QTreeWidget, QListView, QTreeView {{
    background-color: {C['white']};
    border: 1px solid {C['border']};
    border-radius: {R['sm']}px;
    outline: none;
}}
QListWidget::item, QTreeWidget::item, QListView::item, QTreeView::item {{
    padding: 5px 8px;
    color: {C['text_primary']};
}}
QListWidget::item:hover, QTreeWidget::item:hover,
QListView::item:hover, QTreeView::item:hover {{
    background-color: {C['light']};
}}
QListWidget::item:selected, QTreeWidget::item:selected,
QListView::item:selected, QTreeView::item:selected {{
    background-color: {C['primary_light']};
    color: {C['primary_pressed']};
}}

/* ---------- 表格 ---------- */
QTableWidget {{
    border: 1px solid {C['border']};
    border-radius: {R['sm']}px;
    gridline-color: {C['border']};
    background-color: {C['white']};
    selection-background-color: {C['primary_light']};
    selection-color: {C['primary_pressed']};
}}
QTableWidget::item {{
    padding: 6px;
}}
QTableWidget::item:selected {{
    background-color: {C['primary_light']};
    color: {C['primary_pressed']};
}}
QTableWidget::item:hover {{
    background-color: {C['light']};
}}
QHeaderView::section {{
    background-color: {C['subtle']};
    color: {C['text_secondary']};
    padding: 8px 10px;
    border: none;
    border-bottom: 1px solid {C['border']};
    border-right: 1px solid {C['border']};
    font-weight: bold;
    font-size: 12px;
}}
QTableCornerButton::section {{
    background-color: {C['subtle']};
    border: none;
    border-bottom: 1px solid {C['border']};
}}

/* ---------- 分组框 ---------- */
QGroupBox {{
    font-weight: bold;
    font-size: 13px;
    color: {C['text_primary']};
    background-color: {C['white']};
    border: 1px solid {C['border']};
    border-radius: {R['lg']}px;
    margin-top: 12px;
    padding-top: 14px;
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px;
    padding: 0 5px;
    background-color: {C['white']};
}}

/* ---------- 选项卡 ---------- */
QTabWidget::pane {{
    border: 1px solid {C['border']};
    border-radius: {R['sm']}px;
    background-color: {C['white']};
    top: -1px;
}}
QTabBar::tab {{
    padding: 8px 18px;
    background-color: transparent;
    color: {C['text_secondary']};
    border: none;
    border-bottom: 2px solid transparent;
    margin-right: 4px;
}}
QTabBar::tab:selected {{
    color: {C['primary']};
    border-bottom: 2px solid {C['primary']};
    font-weight: bold;
}}
QTabBar::tab:hover {{
    color: {C['primary_pressed']};
}}

/* ---------- 菜单 / 状态栏 ---------- */
QMenuBar {{
    background-color: {C['white']};
    padding: 2px;
}}
QMenuBar::item {{
    padding: 6px 12px;
    border-radius: {R['md']}px;
    color: {C['text_primary']};
}}
QMenuBar::item:selected {{
    background-color: {C['hover_bg']};
    color: {C['primary_pressed']};
}}
QMenu {{
    background-color: {C['white']};
    border: 1px solid {C['border']};
    border-radius: {R['lg']}px;
    padding: 6px;
}}
QMenu::item {{
    padding: 7px 28px;
    border-radius: {R['md']}px;
    color: {C['text_primary']};
}}
QMenu::item:selected {{
    background-color: {C['light']};
    color: {C['primary_pressed']};
}}
QMenu::separator {{
    height: 1px;
    background-color: {C['border']};
    margin: 4px 8px;
}}
QStatusBar {{
    background-color: {C['subtle']};
    color: {C['text_secondary']};
    border-top: 1px solid {C['border']};
    font-size: 11px;
}}

/* ---------- 滚动条（细款） ---------- */
QScrollBar:vertical {{
    background: transparent;
    width: 8px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{
    background-color: {C['gray_light']};
    border-radius: {R['sm']}px;
    min-height: 30px;
}}
QScrollBar::handle:vertical:hover {{
    background-color: {C['gray']};
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 8px;
    margin: 2px;
}}
QScrollBar::handle:horizontal {{
    background-color: {C['gray_light']};
    border-radius: {R['sm']}px;
    min-width: 30px;
}}
QScrollBar::handle:horizontal:hover {{
    background-color: {C['gray']};
}}
QScrollBar::add-line, QScrollBar::sub-line {{
    height: 0;
    width: 0;
}}
QScrollBar::add-page, QScrollBar::sub-page {{
    background: transparent;
}}

/* ---------- 进度条 / 工具提示 ---------- */
QProgressBar {{
    border: 1px solid {C['border']};
    border-radius: {R['sm']}px;
    background-color: {C['light']};
    text-align: center;
    color: {C['text_secondary']};
    font-size: 11px;
    min-height: 14px;
}}
QProgressBar::chunk {{
    background-color: {C['primary']};
    border-radius: 3px;
}}
QToolTip {{
    background-color: {C['text_primary']};
    color: {C['text_light']};
    border: none;
    padding: 6px 10px;
    font-size: 12px;
}}

/* ---------- 消息框 ---------- */
QMessageBox {{
    background-color: {C['white']};
}}
QMessageBox QLabel {{
    color: {C['text_primary']};
    font-size: 13px;
}}
QMessageBox QPushButton {{
    min-width: 76px;
    padding: 6px 18px;
}}
"""


def get_nav_stylesheet():
    """左侧导航样式（对齐 dsra-go Layout.vue：浅蓝底选中项 + 主色左指示条）。"""
    C = COLORS
    return f"""
QListWidget {{
    background-color: transparent;
    border: none;
    padding-top: 6px;
    outline: none;
}}
QListWidget::item {{
    padding: 11px 14px;
    margin: 2px 10px;
    border-radius: {RADIUS['md']}px;
    color: {C['sidebar_text']};
    font-size: 13px;
    border-left: 3px solid transparent;
}}
QListWidget::item:hover {{
    background-color: {C['dark_light']};
    color: {C['text_primary']};
}}
QListWidget::item:selected {{
    background-color: {C['primary_lighter']};
    color: {C['primary']};
    border-left: 3px solid {C['primary']};
    font-weight: bold;
}}
"""
