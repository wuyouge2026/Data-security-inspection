"""
单机版数据安全风险评估软件 - 数据模型类
"""

from dataclasses import dataclass, field
from typing import List, Optional
from datetime import datetime, date


@dataclass
class User:
    """用户模型"""
    id: int = None
    username: str = None
    password_hash: str = None
    role: str = None  # admin, evaluator
    created_at: datetime = None
    last_login: datetime = None
    is_active: bool = True
    must_change_password: bool = False  # 首次登录/存量密码强制改密标记


@dataclass
class Project:
    """评估项目模型"""
    id: int = None
    name: str = None
    organization: str = None
    organization_code: str = None
    address: str = None
    contact_person: str = None
    contact_phone: str = None
    data_security_officer: str = None
    personal_info_officer: str = None
    organization_type: str = None
    industry: str = None
    operating_region: str = None
    foreign_capital: bool = False
    assessment_start_date: date = None
    assessment_end_date: date = None
    assessment_scope: str = None
    created_by: int = None
    created_at: datetime = None
    updated_at: datetime = None
    status: str = 'draft'  # draft, in_progress, completed


@dataclass
class AssessmentTeamMember:
    """评估团队成员模型"""
    id: int = None
    project_id: int = None
    name: str = None
    department: str = None
    position: str = None
    role: str = None  # 组长, 组员, 审核人
    task_allocation: str = None


@dataclass
class BusinessSystem:
    """业务系统模型"""
    id: int = None
    project_id: int = None
    name: str = None
    description: str = None
    data_types: str = None
    user_scale: str = None
    topology_image_path: str = None
    created_at: datetime = None


@dataclass
class DataClassification:
    """数据分类分级模型"""
    id: int = None
    project_id: int = None
    data_name: str = None
    data_category: str = None  # 数据类别
    data_level: str = None  # 数据等级
    data_volume: str = None
    storage_location: str = None
    created_at: datetime = None


@dataclass
class DataActivity:
    """数据处理活动模型"""
    id: int = None
    project_id: int = None
    activity_type: str = None  # 收集, 存储, 使用和加工, 传输, 提供, 公开, 删除, 出境等
    activity_description: str = None
    data_subject: str = None
    data_content: str = None
    processing_purpose: str = None
    legal_basis: str = None
    security_measures: str = None
    created_at: datetime = None


@dataclass
class SecurityMeasure:
    """安全防护措施模型"""
    id: int = None
    project_id: int = None
    measure_type: str = None  # 管理, 技术, 运维等
    measure_name: str = None
    implementation_status: str = None  # 已实施, 计划实施, 未实施
    description: str = None
    evaluation_date: date = None


@dataclass
class SecurityIncident:
    """安全事件模型"""
    id: int = None
    project_id: int = None
    incident_name: str = None
    incident_date: date = None
    incident_content: str = None
    incident_result: str = None
    handling_measures: str = None
    created_at: datetime = None


@dataclass
class Risk:
    """风险识别模型"""
    id: int = None
    project_id: int = None
    risk_dimension: str = None  # 数据安全管理, 数据处理活动, 数据安全技术, 个人信息保护
    risk_category: str = None
    risk_description: str = None
    risk_source: str = None
    affected_assets: str = None
    current_measures: str = None
    created_at: datetime = None
    created_by: int = None


@dataclass
class RiskAnalysis:
    """风险分析模型"""
    id: int = None
    risk_id: int = None
    hazard_level: int = None  # 危害程度 1-5
    likelihood: int = None  # 发生可能性 1-5
    risk_score: float = None  # 风险评分 0-100
    risk_level: str = None  # high, medium, low
    analysis_date: datetime = None
    analyzed_by: int = None


@dataclass
class RiskDisposal:
    """风险处置建议模型"""
    id: int = None
    risk_id: int = None
    disposal_measures: str = None
    priority: str = None  # 高, 中, 低
    responsible_person: str = None
    deadline: date = None
    completion_status: str = 'pending'  # pending, in_progress, completed
    completion_date: date = None


@dataclass
class Interview:
    """访谈记录模型"""
    id: int = None
    project_id: int = None
    interview_date: date = None
    interviewee_name: str = None
    interviewee_position: str = None
    interview_dimension: str = None
    interview_content: str = None
    identified_risks: str = None
    interviewer: int = None
    created_at: datetime = None


@dataclass
class OperationLog:
    """操作日志模型"""
    id: int = None
    user_id: int = None
    operation_type: str = None  # create, update, delete, export, import
    operation_module: str = None
    operation_content: str = None
    operation_result: str = None
    ip_address: str = None
    created_at: datetime = None


@dataclass
class ReportHistory:
    """报告历史模型"""
    id: int = None
    project_id: int = None
    report_version: str = None
    report_path: str = None
    generated_by: int = None
    generated_at: datetime = None


@dataclass
class SystemConfig:
    """系统配置模型"""
    id: int = None
    config_key: str = None
    config_value: str = None
    description: str = None
    updated_at: datetime = None
