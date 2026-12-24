# -*- coding: utf-8 -*-
"""报告导出器（O6-b 拆分：自 report_generation_widget 迁入，无控件触碰）"""
import logging
from datetime import datetime


logger = logging.getLogger("dsra.ui.report.exporter")

from report_templates.data_security_report_template import DISCLAIMER

def export_report_pdf(report_data: dict, file_path: str, *,
                    current_project_id=None, important_report: bool = False,
                    flow_diagram_bytes=None, db=None, template: dict = None):
    """导出 PDF 文档（reportlab）（O6-b 自 ReportGenerationWidget 原样迁入，无控件触碰，可后台线程执行；调用方需先完成 report_data 加载）"""

    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib import colors
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
    except ImportError:
        raise ImportError("请先安装reportlab库：pip install reportlab")

    # 注册中文字体（使用宋体）
    try:
        # 尝试从系统字体目录加载微软雅黑
        pdfmetrics.registerFont(TTFont('Microsoft YaHei', 'C:/Windows/Fonts/msyh.ttc'))
        chinese_font = 'Microsoft YaHei'
    except:
        try:
            pdfmetrics.registerFont(TTFont('Microsoft YaHei', 'msyh.ttc'))
            chinese_font = 'Microsoft YaHei'
        except:
            try:
                # 尝试宋体作为备选
                pdfmetrics.registerFont(TTFont('SimSun', 'C:/Windows/Fonts/simsun.ttc'))
                chinese_font = 'SimSun'
            except:
                try:
                    pdfmetrics.registerFont(TTFont('Chinese', 'C:/Windows/Fonts/simhei.ttf'))
                    chinese_font = 'Chinese'
                except:
                    chinese_font = 'Helvetica'  # 如果找不到中文字体，使用默认字体

    doc = SimpleDocTemplate(file_path, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)

    # 创建样式（正文五号=10.5pt，表格内文字10pt）
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontName=chinese_font,
        fontSize=18,
        alignment=1,  # 居中
        spaceAfter=30
    )
    heading1_style = ParagraphStyle(
        'CustomHeading1',
        parent=styles['Heading1'],
        fontName=chinese_font,
        fontSize=14,
        spaceAfter=12
    )
    heading2_style = ParagraphStyle(
        'CustomHeading2',
        parent=styles['Heading2'],
        fontName=chinese_font,
        fontSize=12,
        spaceAfter=10
    )
    normal_style = ParagraphStyle(
        'CustomNormal',
        parent=styles['Normal'],
        fontName=chinese_font,
        fontSize=10.5,  # 五号字
        spaceAfter=6
    )

    story = []

    # ====== 封面页 ======
    cover_title_style = ParagraphStyle(
        'CoverTitle',
        parent=styles['Normal'],
        fontName=chinese_font,
        fontSize=14,
        alignment=1,
        spaceAfter=20,
        spaceBefore=200
    )
    cover_info_style = ParagraphStyle(
        'CoverInfo',
        parent=styles['Normal'],
        fontName=chinese_font,
        fontSize=10.5,
        alignment=1,
        spaceAfter=10
    )
    cover_label_style = ParagraphStyle(
        'CoverLabel',
        parent=styles['Normal'],
        fontName=chinese_font,
        fontSize=10.5,
        alignment=1,
        spaceAfter=10
    )
    cover_footer_style = ParagraphStyle(
        'CoverFooter',
        parent=styles['Normal'],
        fontName=chinese_font,
        fontSize=10,
        alignment=1,
        spaceAfter=6,
        textColor=colors.grey
    )

    project = report_data['project']

    story.append(Paragraph("网络数据安全风险评估报告", cover_title_style))
    story.append(Spacer(1, 1.5*cm))
    story.append(Paragraph(project.get('name', ''), cover_info_style))
    story.append(Spacer(1, 2*cm))

    info_rows = [
        ('评估单位', project.get('organization', '')),
        ('所属行业', project.get('industry', '')),
        ('评估周期', f"{project.get('assessment_start_date', '—')} 至 {project.get('assessment_end_date', '—')}"),
        ('数据安全负责人', project.get('data_security_officer', '')),
        ('编制日期', datetime.now().strftime('%Y年%m月%d日')),
    ]
    for label, value in info_rows:
        p = Paragraph(f'<b>{label}：</b>{value}', cover_label_style)
        story.append(p)

    story.append(Spacer(1, 3*cm))
    template = template or {}
    _logo = template.get("logo_path")
    if _logo:
        try:
            from reportlab.platypus import Image as _RLImage
            story.insert(0, _RLImage(_logo, width=4*cm, height=4*cm))
        except Exception:
            pass
    if template.get("org_name"):
        story.append(Paragraph(f"编制单位：{template['org_name']}", cover_label_style))
    if template.get("contact"):
        story.append(Paragraph(f"联系方式：{template['contact']}", cover_label_style))
    story.append(Paragraph('符合 GB/T 45577-2025《数据安全技术 数据安全风险评估方法》标准要求', cover_footer_style))
    conf_text = template.get("confidential_text") or '机密 · 仅限授权使用'
    story.append(Paragraph(conf_text, cover_footer_style))
    if template.get("footer_text"):
        story.append(Paragraph(template["footer_text"], cover_footer_style))

    # 封面分页
    from reportlab.platypus import PageBreak
    story.append(PageBreak())

    # ====== 目录页 ======
    toc_title_style = ParagraphStyle(
        'TocTitle',
        parent=styles['Heading1'],
        fontName=chinese_font,
        fontSize=20,
        alignment=1,
        spaceAfter=30
    )
    toc_item_style = ParagraphStyle(
        'TocItem',
        parent=styles['Normal'],
        fontName=chinese_font,
        fontSize=11,
        spaceAfter=8,
        leading=18
    )

    story.append(Paragraph("目  录", toc_title_style))
    story.append(Spacer(1, 0.5*cm))

    toc_data = [
        ('报告封面', 'I'),
        ('目  录', 'II'),
        ('声  明', 'III'),
        ('基本信息表', 'IV'),
        ('1 评估概述', '1'),
        ('2 评估工作开展情况', '2'),
        ('3 网络数据和网络数据处理活动识别', '3'),
        ('4 网络数据安全风险识别', '4'),
        ('5 安全事件情况', '5'),
        ('6 关键业务和供应链网络安全情况', '6'),
        ('7 风险分析与评价', '7'),
        ('8 风险处置建议', '8'),
        ('9 评估结论', '9'),
        ('10 签字确认', '10'),
    ]
    for chapter, page in toc_data:
        dots = '.' * max(1, 58 - len(chapter) - len(page))
        story.append(Paragraph(f'{chapter} {dots} {page}', toc_item_style))

    story.append(PageBreak())

    # ====== 声明 ======
    story.append(Paragraph("声  明", heading1_style))
    story.append(Paragraph(DISCLAIMER['content'], normal_style))
    p = Paragraph(DISCLAIMER['organization'], normal_style)
    p.alignment = 2  # 右对齐
    story.append(p)
    story.append(Spacer(1, 0.5*cm))
    story.append(PageBreak())

    # ====== 基本信息表 ======
    story.append(Paragraph("基本信息表", heading1_style))
    data = [
        ['评估项目名称', project.get('name', ''), '评估单位', project.get('organization', '')],
        ['统一社会信用代码', project.get('organization_code', ''), '单位类型', project.get('organization_type', '')],
        ['所属行业', project.get('industry', ''), '数据安全负责人', project.get('data_security_officer', '')],
        ['评估开始日期', project.get('assessment_start_date', ''), '评估结束日期', project.get('assessment_end_date', '')]
    ]

    table = Table(data, colWidths=[4*cm, 4*cm, 4*cm, 4*cm])
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
        ('BACKGROUND', (2, 0), (2, -1), colors.lightgrey),
        ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (-1, -1), chinese_font),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    story.append(table)
    story.append(Spacer(1, 0.5*cm))

    # 二、评估团队
    story.append(PageBreak())
    story.append(Paragraph("二、评估团队", heading1_style))
    if report_data.get('team_members'):
        data = [['姓名', '部门', '职务', '角色', '任务分工']]
        for member in report_data['team_members']:
            data.append([
                member.get('name', ''),
                member.get('department', ''),
                member.get('position', ''),
                member.get('role', ''),
                member.get('task_allocation', '')
            ])

        table = Table(data, colWidths=[3*cm, 3*cm, 3*cm, 2.5*cm, 4.5*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
    story.append(Spacer(1, 0.5*cm))

    # 三、评估概述
    story.append(PageBreak())
    story.append(Paragraph("三、评估概述", heading1_style))

    story.append(Paragraph("3.1 评估目的", heading2_style))
    story.append(Paragraph("本次数据安全风险评估旨在全面识别和评估被评估单位的网络数据安全风险状况，发现数据安全管理、数据处理活动、"
                          "数据安全技术以及个人信息保护等方面存在的风险隐患，提出针对性的风险处置建议，帮助被评估单位建立完善的数据安全管理体系，"
                          "提升数据安全防护能力，确保数据安全合规。", normal_style))

    story.append(Paragraph("3.2 评估依据", heading2_style))
    story.append(Paragraph("本次评估依据以下法律法规和标准规范进行：", normal_style))
    laws = [
        '《中华人民共和国网络安全法》',
        '《中华人民共和国数据安全法》',
        '《中华人民共和国个人信息保护法》',
        '《数据安全风险评估管理办法》',
        '《GB/T45577-2025 数据安全技术 数据安全风险评估方法》',
        '《网络安全标准实践指南 — 网络数据安全风险评估实施指引》',
        '《GB/T 35273-2020 信息安全技术 个人信息安全规范》',
        '《GB/T 22239-2019 信息安全技术 网络安全等级保护基本要求》'
    ]
    for law in laws:
        story.append(Paragraph(f"• {law}", normal_style))

    story.append(Paragraph("3.3 评估对象和范围", heading2_style))
    story.append(Paragraph("本次评估对象为被评估单位的网络数据安全状况，评估范围包括：", normal_style))
    scopes = [
        '数据安全管理制度和组织架构',
        '数据处理活动（收集、存储、使用、传输、提供、公开、删除等）',
        '数据安全技术措施',
        '个人信息保护措施',
        '数据安全事件处置能力'
    ]
    for scope in scopes:
        story.append(Paragraph(f"• {scope}", normal_style))

    story.append(Paragraph("3.4 评估结论概要", heading2_style))
    stats = report_data.get('risk_stats', {})
    story.append(Paragraph(f"本次评估共识别风险 {stats.get('total', 0)} 项，其中高风险 {stats.get('high', 0)} 项、"
                          f"中风险 {stats.get('medium', 0)} 项、低风险 {stats.get('low', 0)} 项。"
                          "主要风险集中在数据安全管理、数据处理活动、数据安全技术和个人信息保护四个维度。", normal_style))
    story.append(Spacer(1, 0.5*cm))

    # 四、业务系统情况
    story.append(PageBreak())
    story.append(Paragraph("四、业务系统情况", heading1_style))
    if report_data.get('business_systems'):
        data = [['序号', '系统名称', '系统类型', '业务功能', '数据类型', '用户规模', '部署方式']]
        for idx, system in enumerate(report_data['business_systems'], 1):
            data.append([
                str(idx),
                system.get('name', ''),
                system.get('system_type', ''),
                system.get('business_function', ''),
                system.get('data_types', ''),
                system.get('user_scale', ''),
                system.get('deployment_mode', '')
            ])
        table = Table(data, colWidths=[1.2*cm, 2.5*cm, 2*cm, 2.5*cm, 2.5*cm, 2*cm, 2*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
    else:
        story.append(Paragraph("暂无业务系统信息", normal_style))
    story.append(Spacer(1, 0.5*cm))

    # 五、数据分类分级情况
    story.append(PageBreak())
    story.append(Paragraph("五、数据分类分级情况", heading1_style))
    if report_data.get('data_classification'):
        data = [['序号', '数据名称', '数据类型', '数据级别', '数据量', '涉及业务', '涉及系统', '处理活动']]
        for idx, data_item in enumerate(report_data['data_classification'], 1):
            data.append([
                str(idx),
                data_item.get('data_name', ''),
                data_item.get('data_type', ''),
                data_item.get('data_level', ''),
                data_item.get('data_volume', ''),
                data_item.get('involved_business', ''),
                data_item.get('involved_system', ''),
                data_item.get('processing_activities', '')
            ])
        table = Table(data, colWidths=[1*cm, 2*cm, 1.8*cm, 1.5*cm, 1.5*cm, 2*cm, 2*cm, 2.5*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
    else:
        story.append(Paragraph("暂无数据分类分级信息", normal_style))
    story.append(Spacer(1, 0.5*cm))

    # 5.1 数据资产调研情况
    story.append(PageBreak())
    story.append(Paragraph("5.1 数据资产调研情况", heading1_style))
    if report_data.get('data_asset_structured'):
        data = [['序号', '数据资产名称', '数据资产类型', '数据量级', '存储位置', '访问控制', '备份策略', '责任人']]
        for idx, data_item in enumerate(report_data['data_asset_structured'], 1):
            data.append([
                str(idx),
                data_item.get('asset_name', ''),
                data_item.get('asset_type', ''),
                data_item.get('data_scale', ''),
                data_item.get('storage_location', ''),
                data_item.get('access_control', ''),
                data_item.get('backup_strategy', ''),
                data_item.get('responsible_person', '')
            ])
        table = Table(data, colWidths=[1*cm, 2.5*cm, 2*cm, 1.5*cm, 2*cm, 2*cm, 2*cm, 1.5*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
    else:
        story.append(Paragraph("暂无结构化数据资产调研信息", normal_style))
    story.append(Spacer(1, 0.5*cm))

    # 六、数据处理活动情况
    story.append(PageBreak())
    story.append(Paragraph("六、数据处理活动情况", heading1_style))
    if report_data.get('data_activities'):
        data = [['序号', '活动类型', '活动描述', '涉及数据类型', '处理目的', '数据主体', '安全措施']]
        for idx, activity in enumerate(report_data['data_activities'], 1):
            data.append([
                str(idx),
                activity.get('activity_type', ''),
                activity.get('activity_description', '')[:20] + '...',
                activity.get('involved_data_types', ''),
                activity.get('processing_purpose', '')[:15] + '...',
                activity.get('data_subject', ''),
                activity.get('security_measures', '')[:15] + '...'
            ])
        table = Table(data, colWidths=[1*cm, 1.8*cm, 2.5*cm, 2*cm, 2*cm, 2*cm, 2.5*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
    else:
        story.append(Paragraph("暂无数据处理活动信息", normal_style))
    story.append(Spacer(1, 0.5*cm))

    # 七、安全防护措施情况
    story.append(PageBreak())
    story.append(Paragraph("七、安全防护措施情况", heading1_style))
    if report_data.get('security_measures'):
        data = [['序号', '措施类别', '措施名称', '实施状态', '实施范围', '责任部门', '有效性评估']]
        for idx, measure in enumerate(report_data['security_measures'], 1):
            data.append([
                str(idx),
                measure.get('measure_category', ''),
                measure.get('measure_name', ''),
                measure.get('implementation_status', ''),
                measure.get('implementation_scope', '')[:15] + '...',
                measure.get('responsible_dept', ''),
                measure.get('effectiveness_evaluation', '')[:15] + '...'
            ])
        table = Table(data, colWidths=[1*cm, 2*cm, 2.5*cm, 1.8*cm, 2*cm, 2*cm, 2.5*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
    else:
        story.append(Paragraph("暂无安全防护措施信息", normal_style))
    story.append(Spacer(1, 0.5*cm))

    # 八、调研访谈情况
    story.append(PageBreak())
    story.append(Paragraph("八、调研访谈情况", heading1_style))
    if report_data.get('interview_results'):
        interview_stats = report_data.get('interview_stats', {})
        
        # 访谈评估统计
        story.append(Paragraph("8.1 访谈评估统计", heading2_style))
        data = [['评估结果', '数量'],
                ['符合', str(interview_stats.get('符合', 0))],
                ['部分符合', str(interview_stats.get('部分符合', 0))],
                ['不符合', str(interview_stats.get('不符合', 0))],
                ['不适用', str(interview_stats.get('不适用', 0))]]
        table = Table(data, colWidths=[4*cm, 2*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
        story.append(Spacer(1, 0.3*cm))
        
        # 按大项分类统计
        story.append(Paragraph("8.2 按评估大项统计", heading2_style))
        category_stats = {}
        for result in report_data['interview_results']:
            major_cat = result.get('major_category', '未分类')
            if major_cat not in category_stats:
                category_stats[major_cat] = {'符合': 0, '部分符合': 0, '不符合': 0, '不适用': 0}
            res = result.get('result', '不适用')
            if res in category_stats[major_cat]:
                category_stats[major_cat][res] += 1
        
        data = [['评估大项', '符合', '部分符合', '不符合', '不适用']]
        for cat, stats_dict in category_stats.items():
            data.append([
                cat,
                str(stats_dict.get('符合', 0)),
                str(stats_dict.get('部分符合', 0)),
                str(stats_dict.get('不符合', 0)),
                str(stats_dict.get('不适用', 0))
            ])
        table = Table(data, colWidths=[3*cm, 2*cm, 2*cm, 2*cm, 2*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
        story.append(Spacer(1, 0.3*cm))
        
        # 不符合和部分符合的详细说明
        non_compliant_results = [r for r in report_data['interview_results'] if r.get('result') in ['不符合', '部分符合']]
        if non_compliant_results:
            story.append(Paragraph("8.3 不符合/部分符合项详情", heading2_style))
            data = [['序号', '评估大项', '评估子项', '评估内容', '评估结果', '风险说明', '备注']]
            for idx, result in enumerate(non_compliant_results, 1):
                data.append([
                    str(idx),
                    result.get('major_category', ''),
                    result.get('sub_category', ''),
                    result.get('content', '')[:30] + '...' if len(result.get('content', '')) > 30 else result.get('content', ''),
                    result.get('result', ''),
                    result.get('risk_description', '')[:30] + '...' if len(result.get('risk_description', '')) > 30 else result.get('risk_description', ''),
                    result.get('notes', '')[:20] + '...' if len(result.get('notes', '')) > 20 else result.get('notes', '')
                ])
            table = Table(data, colWidths=[0.8*cm, 2*cm, 2*cm, 3*cm, 1.5*cm, 3*cm, 2*cm])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, -1), chinese_font),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(table)
    else:
        story.append(Paragraph("暂无调研访谈记录", normal_style))
    story.append(Spacer(1, 0.5*cm))

    # 九、安全事件情况
    story.append(PageBreak())
    story.append(Paragraph("九、安全事件情况", heading1_style))
    if report_data.get('security_incidents'):
        data = [['序号', '事件名称', '事件类型', '事件级别', '发生日期', '涉及数据类型', '处理结果']]
        for idx, incident in enumerate(report_data['security_incidents'], 1):
            data.append([
                str(idx),
                incident.get('incident_name', ''),
                incident.get('incident_type', ''),
                incident.get('incident_level', ''),
                incident.get('incident_date', ''),
                incident.get('affected_data_types', ''),
                incident.get('incident_result', '')[:15] + '...'
            ])
        table = Table(data, colWidths=[1*cm, 2.5*cm, 2*cm, 1.8*cm, 2*cm, 2.5*cm, 2.5*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
    else:
        story.append(Paragraph("暂无安全事件记录", normal_style))
    story.append(Spacer(1, 0.5*cm))

    # 十一、风险评估情况
    story.append(PageBreak())
    story.append(Paragraph("十一、风险评估情况", heading1_style))

    story.append(Paragraph("11.1 风险总体情况", heading2_style))
    stats = report_data.get('risk_stats', {})
    story.append(Paragraph(f"本次评估共识别风险 {stats.get('total', 0)} 项，其中高风险 {stats.get('high', 0)} 项、"
                          f"中风险 {stats.get('medium', 0)} 项、低风险 {stats.get('low', 0)} 项。", normal_style))

    # 按风险维度分析
    risk_by_dimension = report_data.get('risk_by_dimension', {})
    if risk_by_dimension:
        story.append(Paragraph("11.2 风险维度分布", heading2_style))
        data = [['风险维度', '风险数量', '高风险', '中风险', '低风险']]
        for dim, dim_risks in risk_by_dimension.items():
            high_count = sum(1 for r in dim_risks if r.get('risk_level') == 'high')
            medium_count = sum(1 for r in dim_risks if r.get('risk_level') == 'medium')
            low_count = sum(1 for r in dim_risks if r.get('risk_level') == 'low')
            data.append([dim, str(len(dim_risks)), str(high_count), str(medium_count), str(low_count)])
        table = Table(data, colWidths=[4*cm, 2.5*cm, 2.5*cm, 2.5*cm, 2.5*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
        story.append(Spacer(1, 0.3*cm))

    story.append(Paragraph("11.3 风险详细列表", heading2_style))
    if report_data.get('risks'):
        data = [['序号', '风险维度', '风险类别', '风险等级', '危害程度', '可能性', '风险分值', '处置状态']]
        level_map = {'high': '高', 'medium': '中', 'low': '低', None: '未评估'}
        status_map = {'pending': '待处理', 'in_progress': '处理中', 'completed': '已完成', None: '未处置'}

        for idx, risk in enumerate(report_data['risks'], 1):
            data.append([
                str(idx),
                risk.get('risk_dimension', ''),
                risk.get('risk_category', ''),
                level_map.get(risk.get('risk_level'), '未评估'),
                str(risk.get('hazard_level', 'N/A')),
                str(risk.get('likelihood', 'N/A')),
                str(risk.get('risk_score', 'N/A')),
                status_map.get(risk.get('completion_status'), '未处置')
            ])

        table = Table(data, colWidths=[1.2*cm, 2.5*cm, 2.5*cm, 1.8*cm, 1.5*cm, 1.5*cm, 1.8*cm, 2*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(table)
    story.append(Spacer(1, 0.5*cm))

    # 十二、风险处置建议
    story.append(PageBreak())
    story.append(Paragraph("十二、风险处置建议", heading1_style))
    if report_data.get('risks'):
        for idx, risk in enumerate(report_data['risks'], 1):
            if risk.get('disposal_measures'):
                story.append(Paragraph(f"12.{idx} {risk.get('risk_category', '')}", heading2_style))
                story.append(Paragraph(f"风险描述：{risk.get('risk_description', '')}", normal_style))
                story.append(Paragraph(f"整改措施：{risk.get('disposal_measures', '')}", normal_style))
                story.append(Paragraph(f"负责人：{risk.get('responsible_person', '未指定')}    "
                                      f"完成期限：{risk.get('deadline', '未设定')}    "
                                      f"优先级：{risk.get('priority', '中')}", normal_style))
                story.append(Spacer(1, 0.3*cm))

    # 十三、评估结论
    story.append(PageBreak())
    story.append(Paragraph("十三、评估结论", heading1_style))

    story.append(Paragraph("13.1 总体评价", heading2_style))
    story.append(Paragraph("综合评估结果，被评估单位在数据安全管理、数据处理活动、数据安全技术和个人信息保护等方面存在不同程度的风险。"
                          "评估单位应高度重视数据安全风险，加快整改落实，持续完善数据安全管理体系。", normal_style))

    story.append(Paragraph("13.2 主要发现", heading2_style))
    story.append(Paragraph("本次评估发现的主要问题包括：", normal_style))
    findings = [
        '数据安全管理制度体系有待完善',
        '部分数据处理活动缺乏充分的安全保护措施',
        '数据安全技术防护措施需要加强',
        '个人信息保护机制需要进一步健全'
    ]
    for finding in findings:
        story.append(Paragraph(f"• {finding}", normal_style))

    story.append(Paragraph("13.3 改进建议", heading2_style))
    story.append(Paragraph("针对评估发现的问题，提出以下改进建议：", normal_style))
    suggestions = [
        '建立完善的数据安全管理制度体系，明确数据安全责任',
        '加强数据安全技术防护措施，提升安全防护能力',
        '定期开展数据安全培训，提高全员安全意识',
        '建立数据安全事件应急响应机制，提升应急处置能力',
        '持续跟踪风险处置进度，确保整改措施落实到位',
        '定期开展数据安全风险评估，持续改进数据安全管理水平'
    ]
    for suggestion in suggestions:
        story.append(Paragraph(f"• {suggestion}", normal_style))

    # 十四、附件 - 佐证材料
    story.append(PageBreak())
    story.append(Paragraph("十四、附件 - 佐证材料", heading1_style))
    
    # 获取所有访谈结果的佐证材料
    all_evidence = []
    if db and current_project_id:
        try:
            # 获取所有访谈结果
            interview_results = db.get_interview_results(current_project_id)
            for result in interview_results:
                result_id = result.get('id')
                if result_id:
                    materials = db.get_evidence_materials(result_id)
                    if materials:
                        # 获取评估项内容
                        item_content = result.get('content', '')
                        for material in materials:
                            all_evidence.append({
                                'item_content': item_content,
                                'file_name': material.get('file_name', ''),
                                'file_size': material.get('file_size', 0),
                                'upload_time': material.get('upload_time', ''),
                            })
        except Exception as e:
            print(f"获取佐证材料失败：{e}")
    
    if all_evidence:
        story.append(Paragraph(f"本次评估共上传佐证材料 {len(all_evidence)} 份，清单如下：", normal_style))
        story.append(Spacer(1, 0.3*cm))
        
        # 创建表格数据
        table_data = [['序号', '评估内容', '文件名', '文件大小', '上传时间']]
        
        for idx, evidence in enumerate(all_evidence, 1):
            # 格式化文件大小
            file_size = evidence['file_size']
            if file_size:
                if file_size < 1024:
                    size_str = f"{file_size} B"
                elif file_size < 1024 * 1024:
                    size_str = f"{file_size / 1024:.2f} KB"
                else:
                    size_str = f"{file_size / (1024 * 1024):.2f} MB"
            else:
                size_str = 'N/A'
            
            # 格式化上传时间
            upload_time = evidence['upload_time']
            if upload_time:
                try:
                    if isinstance(upload_time, str):
                        time_str = upload_time.replace('T', ' ')[:19]
                    else:
                        time_str = str(upload_time)[:19]
                except:
                    time_str = str(upload_time)
            else:
                time_str = 'N/A'
            
            # 评估内容截断
            item_content = evidence['item_content']
            if len(item_content) > 50:
                item_content = item_content[:50] + '...'
            
            table_data.append([
                str(idx),
                item_content,
                evidence['file_name'],
                size_str,
                time_str
            ])
        
        # 创建表格
        table = Table(table_data, colWidths=[1.5*cm, 5*cm, 4*cm, 2.5*cm, 4*cm])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('TEXTCOLOR', (0, 1), (-1, -1), colors.black),
            ('FONTNAME', (0, 1), (-1, -1), chinese_font),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
        ]))
        story.append(table)
    else:
        story.append(Paragraph("暂无佐证材料。", normal_style))
    
    story.append(Spacer(1, 0.5*cm))

    # 生成 PDF
    doc.build(story)

