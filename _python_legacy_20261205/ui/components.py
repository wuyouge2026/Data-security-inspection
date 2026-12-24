# -*- coding: utf-8 -*-
"""共享 UI 构件（整改 O8：消除多页面重复的卡片/统计构件）"""

from PyQt6.QtWidgets import QWidget, QVBoxLayout, QLabel
from PyQt6.QtGui import QFont
from . import ui_styles as styles


def card_frame(padding: int = 12):
    """白色圆角卡片容器；返回 (frame, QVBoxLayout)"""
    card = QWidget()
    card.setStyleSheet(f"background-color: {styles.COLORS['white']}; "
                       f"border-radius: 8px; padding: {padding}px;")
    layout = QVBoxLayout(card)
    layout.setSpacing(8)
    return card, layout


def section_title(text: str):
    """卡片内蓝色小节标题"""
    label = QLabel(text)
    label.setFont(QFont("Microsoft YaHei", 11, QFont.Weight.Bold))
    label.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
    return label


def stat_card(key_label: str):
    """统计卡片（标签 + 大号数值）；返回 (frame, value_label)"""
    card = QWidget()
    card.setStyleSheet(f"QFrame {{ background-color: {styles.COLORS['white']}; "
                       f"border: 1px solid {styles.COLORS['border']}; "
                       "border-radius: 8px; padding: 12px; }}")
    layout = QVBoxLayout(card)
    k = QLabel(key_label)
    k.setStyleSheet(f"color: {styles.COLORS['text_secondary']}; font-size: 12px;")
    v = QLabel("—")
    v.setFont(QFont("Microsoft YaHei", 16, QFont.Weight.Bold))
    v.setStyleSheet(f"color: {styles.COLORS['text_primary']};")
    layout.addWidget(k)
    layout.addWidget(v)
    return card, v


def info_card(title: str, body_widget: QWidget):
    """信息卡片（标题 + 内容控件）；返回 QFrame"""
    card = QWidget()
    card.setStyleSheet(f"QFrame {{ background-color: {styles.COLORS['white']}; "
                       f"border: 1px solid {styles.COLORS['border']}; "
                       "border-radius: 8px; padding: 12px; }}")
    layout = QVBoxLayout(card)
    h = QLabel(title)
    h.setFont(QFont("Microsoft YaHei", 11, QFont.Weight.Bold))
    h.setStyleSheet(f"color: {styles.COLORS['primary']};")
    layout.addWidget(h)
    layout.addWidget(body_widget)
    return card
