# -*- coding: utf-8 -*-
"""
统一UI样式定义
所有UI模块应导入此文件以保持样式一致
"""

# ==================== 颜色定义 ====================

COLORS = {
    # 主色调
    'primary': '#3498db',
    'primary_hover': '#2980b9',
    'primary_dark': '#2c3e50',
    
    # 功能色
    'success': '#27ae60',
    'success_hover': '#2ecc71',
    'danger': '#e74c3c',
    'danger_hover': '#c0392b',
    'warning': '#f39c12',
    'info': '#3498db',
    
    # 中性色
    'dark': '#2c3e50',
    'dark_light': '#34495e',
    'gray': '#95a5a6',
    'gray_light': '#bdc3c7',
    'light': '#ecf0f1',
    'white': '#ffffff',
    'bg': '#f5f6fa',
    
    # 文字色
    'text_primary': '#2c3e50',
    'text_secondary': '#7f8c8d',
    'text_light': '#ecf0f1',

    # P4 UI 优化增补：柔和边框 / 浅蓝悬停背景
    'border': '#d5dbe3',
    'hover_bg': '#eaf3fb',
}

# ==================== 字体定义 ====================

FONTS = {
    'title': 'Microsoft YaHei, 16px, bold',
    'section': 'Microsoft YaHei, 14px, bold',
    'normal': 'Microsoft YaHei, 13px',
    'small': 'Microsoft YaHei, 12px',
    'tiny': 'Microsoft YaHei, 11px',
}

# ==================== 间距定义 ====================

SPACING = {
    'xs': 5,
    'sm': 10,
    'md': 15,
    'lg': 20,
    'xl': 30,
}

# ==================== 组件样式 ====================

# 顶部标题栏
HEADER_STYLE = f"""
    QWidget {{
        background-color: {COLORS['dark']};
        color: {COLORS['text_light']};
    }}
"""

# 左侧导航栏
NAV_STYLE = f"""
    QWidget {{
        background-color: {COLORS['dark_light']};
    }}
    QPushButton {{
        text-align: left;
        padding: 15px 20px;
        border: none;
        color: {COLORS['text_light']};
        font-size: 13px;
    }}
    QPushButton:hover {{
        background-color: #4a5f7f;
    }}
    QPushButton:checked {{
        background-color: {COLORS['primary']};
        border-left: 3px solid {COLORS['warning']};
    }}
"""

# 页面容器
PAGE_STYLE = f"""
    background-color: {COLORS['white']};
    border-radius: 8px;
"""

# 页面标题
PAGE_TITLE_STYLE = f"""
    color: {COLORS['text_primary']};
    border-bottom: 2px solid {COLORS['primary']};
    padding-bottom: 10px;
    font-weight: bold;
    font-size: 14px;
"""

# 表单分组
GROUP_STYLE = f"""
    QGroupBox {{
        font-weight: bold;
        font-size: 13px;
        color: {COLORS['text_primary']};
        border: 1px solid {COLORS['gray_light']};
        border-radius: 6px;
        margin-top: 10px;
        padding-top: 10px;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        left: 10px;
        padding: 0 5px;
    }}
"""

# 单行输入框
LINE_EDIT_STYLE = f"""
    QLineEdit {{
        padding: 8px 12px;
        border: 1px solid {COLORS['gray_light']};
        border-radius: 4px;
        font-size: 13px;
        min-height: 36px;
        background-color: {COLORS['white']};
    }}
    QLineEdit:focus {{
        border: 2px solid {COLORS['primary']};
        background-color: #f8f9fa;
    }}
    QLineEdit:hover {{
        border: 1px solid {COLORS['primary']};
    }}
    QLineEdit:disabled {{
        background-color: {COLORS['light']};
        color: {COLORS['gray']};
    }}
"""

# 多行输入框
TEXT_EDIT_STYLE = f"""
    QTextEdit {{
        padding: 10px;
        border: 1px solid {COLORS['gray_light']};
        border-radius: 4px;
        font-size: 13px;
        line-height: 1.6;
        background-color: {COLORS['white']};
    }}
    QTextEdit:focus {{
        border: 2px solid {COLORS['primary']};
    }}
"""

# 下拉框
COMBO_STYLE = f"""
    QComboBox {{
        padding: 8px 12px;
        border: 1px solid {COLORS['gray_light']};
        border-radius: 4px;
        font-size: 13px;
        min-height: 36px;
        background-color: {COLORS['white']};
    }}
    QComboBox:focus {{
        border: 2px solid {COLORS['primary']};
    }}
    QComboBox::drop-down {{
        border: none;
        width: 30px;
    }}
    QComboBox QAbstractItemView {{
        border: 1px solid {COLORS['gray_light']};
        background-color: {COLORS['white']};
        selection-background-color: {COLORS['primary']};
    }}
"""

# 日期选择器
DATE_EDIT_STYLE = f"""
    QDateEdit {{
        padding: 8px 12px;
        border: 1px solid {COLORS['gray_light']};
        border-radius: 4px;
        font-size: 13px;
        min-height: 36px;
    }}
    QDateEdit:focus {{
        border: 2px solid {COLORS['primary']};
    }}
    QDateEdit::drop-down {{
        border: none;
        width: 30px;
    }}
"""

# 主按钮
BUTTON_PRIMARY_STYLE = f"""
    QPushButton {{
        background-color: {COLORS['primary']};
        color: {COLORS['white']};
        border: none;
        padding: 10px 30px;
        border-radius: 4px;
        font-size: 14px;
        font-weight: bold;
        min-height: 36px;
    }}
    QPushButton:hover {{
        background-color: {COLORS['primary_hover']};
    }}
    QPushButton:pressed {{
        background-color: #2471a3;
    }}
    QPushButton:disabled {{
        background-color: {COLORS['gray_light']};
        color: {COLORS['gray']};
    }}
"""

# 次要按钮
BUTTON_SECONDARY_STYLE = f"""
    QPushButton {{
        background-color: {COLORS['gray']};
        color: {COLORS['white']};
        border: none;
        padding: 10px 20px;
        border-radius: 4px;
        font-size: 13px;
        min-height: 36px;
    }}
    QPushButton:hover {{
        background-color: #7f8c8d;
    }}
"""

# 成功按钮
BUTTON_SUCCESS_STYLE = f"""
    QPushButton {{
        background-color: {COLORS['success']};
        color: {COLORS['white']};
        border: none;
        padding: 8px 16px;
        border-radius: 4px;
        font-size: 13px;
    }}
    QPushButton:hover {{
        background-color: {COLORS['success_hover']};
    }}
"""

# 危险按钮
BUTTON_DANGER_STYLE = f"""
    QPushButton {{
        background-color: {COLORS['danger']};
        color: {COLORS['white']};
        border: none;
        padding: 8px 16px;
        border-radius: 4px;
        font-size: 13px;
    }}
    QPushButton:hover {{
        background-color: {COLORS['danger_hover']};
    }}
"""

# 表格
TABLE_STYLE = f"""
    QTableWidget {{
        border: 1px solid {COLORS['gray_light']};
        border-radius: 4px;
        gridline-color: {COLORS['light']};
        background-color: {COLORS['white']};
    }}
    QTableWidget::item {{
        padding: 5px;
    }}
    QTableWidget::item:selected {{
        background-color: {COLORS['primary']};
        color: {COLORS['white']};
    }}
    QTableWidget::item:hover {{
        background-color: #ebf5fb;
    }}
    QHeaderView::section {{
        background-color: {COLORS['dark_light']};
        color: {COLORS['text_light']};
        padding: 10px;
        border: none;
        font-weight: bold;
    }}
"""

# 选项卡
TAB_STYLE = f"""
    QTabWidget::pane {{
        border: 1px solid {COLORS['gray_light']};
        border-radius: 4px;
        background-color: {COLORS['white']};
    }}
    QTabBar::tab {{
        padding: 10px 20px;
        background-color: {COLORS['light']};
        color: {COLORS['text_secondary']};
        border: none;
        margin-right: 2px;
    }}
    QTabBar::tab:selected {{
        background-color: {COLORS['white']};
        color: {COLORS['primary']};
        font-weight: bold;
    }}
    QTabBar::tab:hover {{
        background-color: {COLORS['white']};
        color: {COLORS['primary']};
    }}
"""

# 滚动条
SCROLL_STYLE = f"""
    QScrollArea {{
        border: none;
        background-color: {COLORS['bg']};
    }}
    QScrollBar:vertical {{
        background-color: {COLORS['gray_light']};
        width: 12px;
        border-radius: 6px;
    }}
    QScrollBar::handle:vertical {{
        background-color: {COLORS['gray']};
        border-radius: 6px;
        min-height: 30px;
    }}
    QScrollBar::handle:vertical:hover {{
        background-color: #7f8c8d;
    }}
    QScrollBar:horizontal {{
        background-color: {COLORS['gray_light']};
        height: 12px;
        border-radius: 6px;
    }}
    QScrollBar::handle:horizontal {{
        background-color: {COLORS['gray']};
        border-radius: 6px;
        min-width: 30px;
    }}
"""

# 提示标签
HINT_STYLE = f"""
    color: {COLORS['text_secondary']};
    font-size: 12px;
    padding: 10px;
"""

# 信息提示
INFO_STYLE = f"""
    color: {COLORS['primary']};
    font-size: 12px;
    padding: 10px;
    background-color: #ebf5fb;
    border-radius: 4px;
"""

# 底部操作栏
ACTION_BAR_STYLE = f"""
    background-color: {COLORS['white']};
    border-top: 1px solid {COLORS['gray_light']};
    padding: 15px;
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


# ==================== 应用级全局样式（P4 UI 优化） ====================

def get_app_stylesheet():
    """应用级全局样式表。

    设计原则：
    - 只统一"未显式设置样式"的控件外观；各模块通过 setStyleSheet 设置的
      内联样式优先级更高，不受影响（渐进式统一，不破坏现有 178 处内联）。
    - 输入控件族统一内边距/圆角/焦点色；按钮含悬停/按下/禁用三态；
      表格/菜单/选项卡/滚动条/工具提示统一质感。
    """
    C = COLORS
    return f"""
* {{
    font-family: "Microsoft YaHei", "微软雅黑";
}}
QWidget {{
    color: {C['text_primary']};
}}
QMainWindow, QDialog {{
    background-color: {C['bg']};
}}
QLabel {{
    background: transparent;
}}

/* ---------- 输入控件族 ---------- */
QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QDateEdit, QTimeEdit,
QDateTimeEdit, QSpinBox, QDoubleSpinBox {{
    padding: 5px 10px;
    border: 1px solid {C['border']};
    border-radius: 4px;
    background-color: {C['white']};
    selection-background-color: {C['primary']};
    selection-color: {C['white']};
}}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus,
QDateEdit:focus, QTimeEdit:focus, QDateTimeEdit:focus, QSpinBox:focus,
QDoubleSpinBox:focus {{
    border: 1px solid {C['primary']};
}}
QLineEdit:hover, QTextEdit:hover, QPlainTextEdit:hover, QComboBox:hover,
QDateEdit:hover, QSpinBox:hover, QDoubleSpinBox:hover {{
    border: 1px solid {C['primary']};
}}
QLineEdit:disabled, QTextEdit:disabled, QPlainTextEdit:disabled,
QComboBox:disabled, QDateEdit:disabled, QSpinBox:disabled,
QDoubleSpinBox:disabled {{
    background-color: {C['light']};
    color: {C['gray']};
}}
QComboBox::drop-down {{
    border: none;
    width: 24px;
}}
QComboBox QAbstractItemView {{
    border: 1px solid {C['border']};
    background-color: {C['white']};
    selection-background-color: {C['primary']};
    selection-color: {C['white']};
    outline: none;
}}

/* ---------- 按钮（基础三态） ---------- */
QPushButton {{
    background-color: {C['light']};
    color: {C['text_primary']};
    border: 1px solid {C['border']};
    border-radius: 4px;
    padding: 6px 14px;
    min-height: 18px;
}}
QPushButton:hover {{
    background-color: {C['hover_bg']};
    border: 1px solid {C['primary']};
    color: {C['primary']};
}}
QPushButton:pressed {{
    background-color: {C['primary']};
    color: {C['white']};
}}
QPushButton:disabled {{
    background-color: {C['light']};
    color: {C['gray_light']};
    border: 1px solid {C['border']};
}}

/* ---------- 表格 ---------- */
QTableWidget, QTableView {{
    border: 1px solid {C['border']};
    border-radius: 4px;
    gridline-color: {C['light']};
    background-color: {C['white']};
    selection-background-color: {C['primary']};
    selection-color: {C['white']};
}}
QTableWidget::item, QTableView::item {{
    padding: 4px 8px;
    border: none;
}}
QTableWidget::item:selected, QTableView::item:selected {{
    color: {C['white']};
}}
QHeaderView {{
    background-color: {C['light']};
    border: none;
}}
QHeaderView::section {{
    background-color: #eef1f6;
    color: {C['text_primary']};
    padding: 8px 10px;
    border: none;
    border-right: 1px solid {C['border']};
    border-bottom: 1px solid {C['border']};
    font-weight: bold;
}}

/* ---------- 分组框 ---------- */
QGroupBox {{
    font-weight: bold;
    border: 1px solid {C['border']};
    border-radius: 6px;
    margin-top: 10px;
    padding-top: 6px;
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 5px;
    color: {C['text_primary']};
}}

/* ---------- 选项卡 ---------- */
QTabWidget::pane {{
    border: 1px solid {C['border']};
    border-radius: 4px;
    background-color: {C['white']};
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
    color: {C['primary']};
}}

/* ---------- 菜单 / 状态栏 ---------- */
QMenuBar {{
    background-color: {C['white']};
    padding: 2px;
}}
QMenuBar::item {{
    padding: 6px 12px;
    border-radius: 4px;
    color: {C['text_primary']};
}}
QMenuBar::item:selected {{
    background-color: {C['hover_bg']};
    color: {C['primary']};
}}
QMenu {{
    background-color: {C['white']};
    border: 1px solid {C['border']};
    padding: 4px;
}}
QMenu::item {{
    padding: 7px 24px;
    border-radius: 4px;
    color: {C['text_primary']};
}}
QMenu::item:selected {{
    background-color: {C['primary']};
    color: {C['white']};
}}
QMenu::separator {{
    height: 1px;
    background-color: {C['border']};
    margin: 4px 8px;
}}
QStatusBar {{
    background-color: {C['white']};
    color: {C['text_secondary']};
    border-top: 1px solid {C['border']};
}}

/* ---------- 滚动条（细款） ---------- */
QScrollBar:vertical {{
    background: transparent;
    width: 8px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{
    background-color: {C['gray_light']};
    border-radius: 4px;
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
    border-radius: 4px;
    min-width: 30px;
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
    border-radius: 4px;
    background-color: {C['light']};
    text-align: center;
    color: {C['text_primary']};
    min-height: 16px;
}}
QProgressBar::chunk {{
    background-color: {C['primary']};
    border-radius: 3px;
}}
QToolTip {{
    background-color: {C['dark']};
    color: {C['text_light']};
    border: none;
    padding: 6px 10px;
}}
"""


def get_nav_stylesheet():
    """左侧导航样式（圆角选中项 + 左侧指示条，供主窗口导航列表使用）。"""
    C = COLORS
    return f"""
QListWidget {{
    background-color: {C['dark']};
    border: none;
    padding-top: 8px;
    outline: none;
}}
QListWidget::item {{
    padding: 12px 16px;
    margin: 2px 10px;
    border-radius: 6px;
    color: {C['text_light']};
    font-size: 13px;
    border-left: 3px solid transparent;
}}
QListWidget::item:hover {{
    background-color: {C['dark_light']};
}}
QListWidget::item:selected {{
    background-color: {C['primary']};
    color: {C['white']};
    border-left: 3px solid {C['warning']};
    font-weight: bold;
}}
"""
