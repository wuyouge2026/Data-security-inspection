# -*- coding: utf-8 -*-
"""数据库管理门面（O6 拆分后组合全部领域仓储）。

公开方法集与拆分前完全一致；全部既有调用方（self.db.xxx）零改动。
"""
from repositories.users import UsersRepoMixin
from repositories.logs import LogsRepoMixin
from repositories.interview import InterviewRepoMixin
from repositories.evidence import EvidenceRepoMixin
from repositories.techcheck import TechcheckRepoMixin
from repositories.dataasset import DataassetRepoMixin
from repositories.reports import ReportsRepoMixin
from repositories.layerb import LayerbRepoMixin
from repositories.nvd import NvdRepoMixin
from repositories.dbprobe import DbProbeRepoMixin
from repositories.toolruns import ToolRunsRepoMixin
from repositories.base import DatabaseCore


class DatabaseManager(DatabaseCore, UsersRepoMixin, LogsRepoMixin, InterviewRepoMixin, EvidenceRepoMixin, TechcheckRepoMixin, DataassetRepoMixin, ReportsRepoMixin, LayerbRepoMixin, NvdRepoMixin, DbProbeRepoMixin, ToolRunsRepoMixin):
    """单机版数据安全风险评估软件 —— 数据库管理门面"""
    pass
