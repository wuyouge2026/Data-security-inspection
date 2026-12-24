# -*- coding: utf-8 -*-
"""数据库管理模块 —— 兼容门面（O6 拆分）

实现已分层迁至 repositories/ 包（base 核心 + 领域 Mixin 组合）；
本模块保持既有导入路径（from database import DatabaseManager）与
模块级符号（CURRENT_BANK_VERSION / _get_base_dir）完全兼容。
"""
from repositories.base import CURRENT_BANK_VERSION, _get_base_dir  # noqa: F401
from repositories.manager import DatabaseManager

__all__ = ["DatabaseManager", "CURRENT_BANK_VERSION", "_get_base_dir"]
