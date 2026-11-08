# -*- coding: utf-8 -*-
"""
数据安全风险评估报告模板 - Python 数据结构
符合 GB/T 45577-2025 标准要求
"""

REPORT_INFO = {
    "report_title": "数据安全风险评估报告",
    "organization": "[XX 单位]",
}

ASSESSMENT_BASIS = [
    "《中华人民共和国网络安全法》",
    "《中华人民共和国数据安全法》",
    "《中华人民共和国个人信息保护法》",
    "《数据安全风险评估管理办法》",
    "GB/T 45577《数据安全技术 数据安全风险评估方法》",
    "《网络安全标准实践指南 — 网络数据安全风险评估实施指引》",
    "GB/T 35273《信息安全技术 个人信息安全规范》",
    "GB/T 22239《信息安全技术 网络安全等级保护基本要求》",
]

TABLE_OF_CONTENTS = [
    {"chapter": "报告封面", "page": "I"},
    {"chapter": "目录", "page": "II"},
    {"chapter": "声明", "page": "III"},
    {"chapter": "基本信息表", "page": "IV"},
    {"chapter": "1 评估概述", "page": "1"},
    {"chapter": "2 评估工作开展情况", "page": "2"},
    {"chapter": "3 网络数据和网络数据处理活动识别", "page": "3"},
    {"chapter": "4 网络数据安全风险识别", "page": "4"},
    {"chapter": "5 安全事件情况", "page": "5"},
    {"chapter": "6 关键业务和供应链网络安全情况", "page": "6"},
    {"chapter": "7 风险分析与评价", "page": "7"},
    {"chapter": "8 风险处置建议", "page": "8"},
    {"chapter": "9 评估结论", "page": "9"},
    {"chapter": "10 签字确认", "page": "10"},
    {"chapter": "6 关键业务和供应链网络安全情况", "page": "16"},
    {"chapter": "7 风险分析与评价", "page": "17"},
    {"chapter": "8 风险处置", "page": "17"},
]

DISCLAIMER = {
    "title": "声明",
    "content": "本报告是 [XX 单位] 的数据安全风险评估报告。评估结论依据被评估方当时的安全状态作出。",
    "organization": "[XX 单位]",
}

BASIC_INFO = {
    "被评估方_单位名称": "",
    "被评估方_统一社会信用代码": "",
    "被评估方_单位地址": "",
    "被评估方_邮政编码": "",
    "联系人_姓名": "",
    "联系人_职务职称": "",
    "联系人_联系方式": "",
    "联系人_所属部门": "",
    "真实性声明": "被评估方承诺：提供的所有材料准确、真实、合法、有效，并愿为此承担有关法律责任。",
    "网络数据安全负责人": "",
}

ASSESSMENT_OVERVIEW = {
    "purpose": "为贯彻落实相关法律法规要求，开展数据安全风险评估。",
    "basis": ASSESSMENT_BASIS,
    "object": "本次评估对象为被评估单位的数据安全状况",
    "scope": [
        "数据安全管理制度和组织架构",
        "数据处理活动（收集、存储、使用、传输、提供、公开、删除等）",
        "数据安全技术措施",
        "个人信息保护措施",
        "数据安全事件处置能力",
    ]
}

ASSESSMENT_SCHEDULE = {
    "phases": [
        {
            "name": "评估准备",
            "activities": [
                "确定评估范围",
                "组建评估团队",
                "制定评估方案"
            ]
        },
        {
            "name": "信息调研",
            "activities": [
                "基本情况",
                "业务系统",
                "数据处理活动",
                "安全措施"
            ]
        },
        {
            "name": "风险识别",
            "activities": [
                "数据安全管理",
                "数据处理活动",
                "数据安全技术",
                "个人信息保护"
            ]
        },
        {
            "name": "风险分析与评价",
            "activities": [
                "问题清单",
                "风险分析",
                "风险评价",
                "风险清单"
            ]
        },
        {
            "name": "评估总结",
            "activities": [
                "编制报告",
                "处置建议"
            ]
        },
    ]
}

DATA_PROCESSOR_INFO = {
    "单位名称": "",
    "统一社会信用代码": "",
    "单位地址": "",
    "邮政编码": "",
    "联系人": {
        "姓名": "",
        "职务职称": "",
        "联系方式": "",
        "所属部门": "",
    },
    "网络数据安全负责人": "",
}

BUSINESS_INFO = {
    "业务系统": [],
    "数据处理活动": [],
}

DATA_CLASSIFICATION = {
    "数据分类": [],
    "数据分级": [],
}

DATA_PROCESSING_ACTIVITIES = {
    "收集": [],
    "存储": [],
    "使用": [],
    "传输": [],
    "提供": [],
    "公开": [],
    "删除": [],
}

SECURITY_MEASURES = {
    "管理措施": [],
    "技术措施": [],
    "组织措施": [],
}

SECURITY_INCIDENTS = {
    "已发生事件": [],
    "应急演练": [],
}

RISK_IDENTIFICATION = {
    "management_risks": [],  # 数据安全管理风险
    "processing_risks": [],  # 数据处理活动风险
    "technical_risks": [],   # 数据安全技术风险
    "personal_info_risks": [],  # 个人信息保护风险
}

RISK_ANALYSIS = {
    "risk_summary": [],
    "risk_by_level": {
        "high": [],
        "medium": [],
        "low": [],
    },
    "risk_by_dimension": {
        "management": [],
        "processing": [],
        "technical": [],
        "personal_info": [],
    },
}

RISK_MITIGATION = {
    "recommendations": [],
    "action_plan": [],
}

ASSESSMENT_CONCLUSION = {
    "overall_evaluation": "综合评估结果，被评估单位在数据安全管理、数据处理活动、数据安全技术和个人信息保护等方面存在不同程度的风险。",
    "main_findings": [
        "数据安全管理制度体系有待完善",
        "部分数据处理活动缺乏充分的安全保护措施",
        "数据安全技术防护措施需要加强",
        "个人信息保护机制需要进一步健全",
    ],
    "improvement_suggestions": [
        "建立完善的数据安全管理制度体系，明确数据安全责任",
        "加强数据安全技术防护措施，提升安全防护能力",
        "定期开展数据安全培训，提高全员安全意识",
        "建立数据安全事件应急响应机制，提升应急处置能力",
        "持续跟踪风险处置进度，确保整改措施落实到位",
        "定期开展数据安全风险评估，持续改进数据安全管理水平",
    ],
}


def get_report_structure():
    """获取报告结构"""
    return {
        "report_info": REPORT_INFO,
        "assessment_basis": ASSESSMENT_BASIS,
        "table_of_contents": TABLE_OF_CONTENTS,
        "disclaimer": DISCLAIMER,
        "basic_info": BASIC_INFO,
        "assessment_overview": ASSESSMENT_OVERVIEW,
        "assessment_schedule": ASSESSMENT_SCHEDULE,
        "data_processor_info": DATA_PROCESSOR_INFO,
        "business_info": BUSINESS_INFO,
        "data_classification": DATA_CLASSIFICATION,
        "data_processing_activities": DATA_PROCESSING_ACTIVITIES,
        "security_measures": SECURITY_MEASURES,
        "security_incidents": SECURITY_INCIDENTS,
        "risk_identification": RISK_IDENTIFICATION,
        "risk_analysis": RISK_ANALYSIS,
        "risk_mitigation": RISK_MITIGATION,
        "assessment_conclusion": ASSESSMENT_CONCLUSION,
    }


if __name__ == "__main__":
    print("=" * 50)
    print("数据安全风险评估报告模板 - Python 数据结构")
    print("=" * 50)
    print("报告标题:", REPORT_INFO["report_title"])
    print("评估依据:", len(ASSESSMENT_BASIS), "项")
    print("目录章节:", len(TABLE_OF_CONTENTS), "项")
    print("\n报告结构:")
    for key, value in get_report_structure().items():
        if isinstance(value, dict):
            print(f"  {key}: {len(value)} 项")
        elif isinstance(value, list):
            print(f"  {key}: {len(value)} 项")
        else:
            print(f"  {key}: {value}")
