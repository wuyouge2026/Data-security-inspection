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
