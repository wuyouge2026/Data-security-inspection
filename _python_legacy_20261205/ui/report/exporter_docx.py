# -*- coding: utf-8 -*-
"""报告导出器（O6-b 拆分：自 report_generation_widget 迁入，无控件触碰）"""
import logging
import os
from datetime import datetime


logger = logging.getLogger("dsra.ui.report.exporter")

from report_templates.data_security_report_template import DISCLAIMER

def export_report_docx(report_data: dict, file_path: str, *,
                    current_project_id=None, important_report: bool = False,
                    flow_diagram_bytes=None, db=None, template: dict = None):
    """导出 Word 文档（python-docx）（O6-b 自 ReportGenerationWidget 原样迁入，无控件触碰，可后台线程执行；调用方需先完成 report_data 加载）"""

    try:
        from docx import Document
        from docx.shared import Pt, Inches, RGBColor
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.oxml.ns import qn
        from docx.oxml import OxmlElement
    except ImportError:
        raise ImportError("请先安装 python-docx 库：pip install python-docx")

    doc = Document()

    # N10：封面 Logo（可选）
    _logo = (template or {}).get("logo_path")
    if _logo and os.path.isfile(_logo):
        try:
            _p = doc.add_paragraph()
            _p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            _p.add_run().add_picture(_logo, width=Inches(1.6))
        except Exception:
            pass

    # 设置默认字体和段落格式
    style = doc.styles['Normal']
    style.font.name = '微软雅黑'
    style.font.size = Pt(12)
    style._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')
    
    # 设置段落格式：首行缩进 2 字符，1.5 倍行距，段前段后 0
    paragraph_format = style.paragraph_format
    paragraph_format.first_line_indent = Pt(24)  # 首行缩进 2 字符（12pt * 2 = 24pt）
    paragraph_format.line_spacing = Pt(18)  # 1.5 倍行距（12pt * 1.5 = 18pt）
    paragraph_format.space_before = Pt(0)  # 段前 0
    paragraph_format.space_after = Pt(0)  # 段后 0
    
    # 设置标题样式也为宋体
    for s in doc.styles:
        if s.name.startswith('Heading'):
            s.font.name = '微软雅黑'
            s._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')
            # 标题不缩进，但设置行距和间距
            try:
                if hasattr(s, 'paragraph_format'):
                    s.paragraph_format.line_spacing = Pt(18)
                    s.paragraph_format.space_before = Pt(0)
                    s.paragraph_format.space_after = Pt(0)
            except:
                pass  # 如果样式没有 paragraph_format 属性，跳过
    
    def set_paragraph_format(paragraph, first_line_indent=True):
        """设置段落格式"""
        if paragraph:
            pPr = paragraph._element.get_or_add_pPr()
            
            # 设置首行缩进
            if first_line_indent:
                ind = OxmlElement('w:ind')
                ind.set(qn('w:firstLine'), '400')  # 约 2 字符
                pPr.append(ind)
            
            # 设置 1.5 倍行距
            spacing = OxmlElement('w:spacing')
            spacing.set(qn('w:line'), '360')  # 1.5 倍行距（12pt * 1.5 * 20 = 360 twips）
            spacing.set(qn('w:lineRule'), 'auto')
            pPr.append(spacing)
            
            # 设置段前段后间距为 0
            spacing.set(qn('w:before'), '0')
            spacing.set(qn('w:after'), '0')
    
    def set_font(paragraph, font_name='微软雅黑', font_size=10.5):
        """设置段落字体（默认：微软雅黑，五号=10.5pt）"""
        if paragraph and paragraph.runs:
            for run in paragraph.runs:
                run.font.name = font_name
                run.font.size = Pt(font_size)
                run._element.rPr.rFonts.set(qn('w:eastAsia'), font_name)
            # 设置段落格式
            set_paragraph_format(paragraph)
    
    def set_heading_font(heading, font_name='微软雅黑', font_size=14):
        """设置标题字体（默认：微软雅黑，14pt）"""
        if heading:
            try:
                # 尝试设置 heading 的字体
                if hasattr(heading, '_element') and hasattr(heading._element, 'rPr'):
                    heading._element.rPr.rFonts.set(qn('w:eastAsia'), font_name)
                if heading.runs:
                    for run in heading.runs:
                        run.font.name = font_name
                        run.font.size = Pt(font_size)
                        run._element.rPr.rFonts.set(qn('w:eastAsia'), font_name)
                # 标题不设置首行缩进
                set_paragraph_format(heading, first_line_indent=False)
            except Exception:
                # 如果设置失败，使用 set_font 方法
                set_font(heading, font_name, font_size)

    def set_table_font(table, font_name='微软雅黑', font_size=10):
        """设置表格字体（默认：微软雅黑，10pt）"""
        for row in table.rows:
            for cell in row.cells:
                for paragraph in cell.paragraphs:
                    for run in paragraph.runs:
                        run.font.name = font_name
                        run.font.size = Pt(font_size)
                        run._element.rPr.rFonts.set(qn('w:eastAsia'), font_name)

    # ====== 封面页 ======
    def add_blank_line(count=1):
        for _ in range(count):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)

    # 封面标题
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title.add_run('网络数据安全风险评估报告')
    run.font.name = '微软雅黑'
    run.font.size = Pt(14)
    run.bold = True
    run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

    add_blank_line(8)

    # 封面项目信息
    project = report_data['project']
    info_lines = [
        ('项目名称', project.get('name', '')),
        ('评估单位', project.get('organization', '')),
        ('所属行业', project.get('industry', '')),
        ('评估周期', f"{project.get('assessment_start_date', '—')} 至 {project.get('assessment_end_date', '—')}"),
        ('数据安全负责人', project.get('data_security_officer', '')),
        ('编制日期', datetime.now().strftime('%Y年%m月%d日')),
    ]
    for label, value in info_lines:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(6)
        p.paragraph_format.space_after = Pt(6)
        run = p.add_run(f'{label}：')
        run.font.name = '微软雅黑'
        run.font.size = Pt(14)
        run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')
        run.bold = True
        run2 = p.add_run(value)
        run2.font.name = '微软雅黑'
        run2.font.size = Pt(14)
        run2._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

    # ---- N10：报告模板定制（编制单位/联系人/页眉页脚文案） ----
    template = template or {}
    if template.get("org_name"):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f"编制单位：{template['org_name']}")
        run.font.name = '微软雅黑'
        run.font.size = Pt(14)
        run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')
    if template.get("contact"):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f"联系方式：{template['contact']}")
        run.font.name = '微软雅黑'
        run.font.size = Pt(12)
        run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

    add_blank_line(10)

    # 页眉（N10）
    if template.get("header_text"):
        try:
            hdr = doc.sections[0].header
            hp = hdr.paragraphs[0] if hdr.paragraphs else hdr.add_paragraph()
            hp.text = ""
            hr = hp.add_run(template["header_text"])
            hr.font.name = '微软雅黑'
            hr.font.size = Pt(9)
            hr.font.color.rgb = RGBColor(0x88, 0x88, 0x88)
            hr._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')
        except Exception:
            pass

    # 封面底部
    footer_p = doc.add_paragraph()
    footer_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    footer_run = footer_p.add_run('符合 GB/T 45577-2025《数据安全技术 数据安全风险评估方法》标准要求')
    footer_run.font.name = '微软雅黑'
    footer_run.font.size = Pt(10)
    footer_run.font.color.rgb = RGBColor(0x88, 0x88, 0x88)
    footer_run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')
    if template.get("footer_text"):
        ft = doc.add_paragraph()
        ft.alignment = WD_ALIGN_PARAGRAPH.CENTER
        ftr = ft.add_run(template["footer_text"])
        ftr.font.name = '微软雅黑'
        ftr.font.size = Pt(10)
        ftr.font.color.rgb = RGBColor(0x88, 0x88, 0x88)
        ftr._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

    # 封面分页
    doc.add_page_break()

    # ====== 目录页 ======
    toc_heading = doc.add_paragraph()
    toc_heading.alignment = WD_ALIGN_PARAGRAPH.CENTER
    toc_run = toc_heading.add_run('目 录')
    toc_run.font.name = '微软雅黑'
    toc_run.font.size = Pt(14)
    toc_run.bold = True
    toc_run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

    add_blank_line(2)

    toc_items = [
        '报告封面',
        '目 录',
        '声明',
        '基本信息表',
        '1 评估概述',
        '2 评估工作开展情况',
        '3 网络数据和网络数据处理活动识别',
        '4 网络数据安全风险识别',
        '5 安全事件情况',
        '6 关键业务和供应链网络安全情况',
        '7 风险分析与评价',
        '8 风险处置建议',
        '9 评估结论',
        '10 签字确认',
    ]
    toc_pages = ['I', 'II', 'III', 'IV', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10']
    for item, pg in zip(toc_items, toc_pages):
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(4)
        p.paragraph_format.space_after = Pt(4)
        run = p.add_run(item)
        run.font.name = '微软雅黑'
        run.font.size = Pt(12)
        run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')
        # 填满到页码
        p.add_run(' ' + ('.' * max(1, 60 - len(item))) + ' ' + pg).font.name = '微软雅黑'
        p.runs[-1].font.size = Pt(12)
        p.runs[-1]._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

    # 目录分页
    doc.add_page_break()

    # ====== 声明 ======
    heading = doc.add_heading('声  明', 1)
    set_heading_font(heading, '微软雅黑', 14)
    p = doc.add_paragraph(DISCLAIMER['content'])
    set_font(p, '微软雅黑', 10.5)
    p.paragraph_format.first_line_indent = Pt(21)  # 约2字符
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = p.add_run(DISCLAIMER['organization'])
    run.font.name = '微软雅黑'
    run.font.size = Pt(10.5)
    run._element.rPr.rFonts.set(qn('w:eastAsia'), '微软雅黑')

    doc.add_page_break()

    # ====== 基本信息表 ======
    heading = doc.add_heading('基本信息表', 1)
    set_heading_font(heading, '微软雅黑', 14)
    table = doc.add_table(rows=4, cols=4)
    table.style = 'Light Grid Accent 1'
    set_table_font(table, '微软雅黑', 10)

    cells = table.rows[0].cells
    cells[0].text = '评估项目名称'
    cells[1].text = project.get('name', '')
    cells[2].text = '评估单位'
    cells[3].text = project.get('organization', '')

    cells = table.rows[1].cells
    cells[0].text = '统一社会信用代码'
    cells[1].text = project.get('organization_code', '')
    cells[2].text = '单位类型'
    cells[3].text = project.get('organization_type', '')

    cells = table.rows[2].cells
    cells[0].text = '所属行业'
    cells[1].text = project.get('industry', '')
    cells[2].text = '数据安全负责人'
    cells[3].text = project.get('data_security_officer', '')

    cells = table.rows[3].cells
    cells[0].text = '评估开始日期'
    cells[1].text = project.get('assessment_start_date', '')
    cells[2].text = '评估结束日期'
    cells[3].text = project.get('assessment_end_date', '')
    set_heading_font(heading, '微软雅黑', 16)
    table = doc.add_table(rows=4, cols=4)
    table.style = 'Light Grid Accent 1'
    set_table_font(table, '微软雅黑', 10)

    project = report_data['project']
    cells = table.rows[0].cells
    cells[0].text = '评估项目名称'
    cells[1].text = project.get('name', '')
    cells[2].text = '评估单位'
    cells[3].text = project.get('organization', '')

    cells = table.rows[1].cells
    cells[0].text = '统一社会信用代码'
    cells[1].text = project.get('organization_code', '')
    cells[2].text = '单位类型'
    cells[3].text = project.get('organization_type', '')

    cells = table.rows[2].cells
    cells[0].text = '所属行业'
    cells[1].text = project.get('industry', '')
    cells[2].text = '数据安全负责人'
    cells[3].text = project.get('data_security_officer', '')

    cells = table.rows[3].cells
    cells[0].text = '评估开始日期'
    cells[1].text = project.get('assessment_start_date', '')
    cells[2].text = '评估结束日期'
    cells[3].text = project.get('assessment_end_date', '')

    # 二、评估工作开展情况
    doc.add_page_break()
    doc.add_heading('二、评估工作开展情况', 1)
    if report_data.get('team_members'):
        table = doc.add_table(rows=1, cols=5)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '姓名'
        hdr_cells[1].text = '部门'
        hdr_cells[2].text = '职务'
        hdr_cells[3].text = '角色'
        hdr_cells[4].text = '任务分工'

        for member in report_data['team_members']:
            row_cells = table.add_row().cells
            row_cells[0].text = member.get('name', '')
            row_cells[1].text = member.get('department', '')
            row_cells[2].text = member.get('position', '')
            row_cells[3].text = member.get('role', '')
            row_cells[4].text = member.get('task_allocation', '')

    # 三、评估概述
    doc.add_page_break()
    doc.add_heading('三、评估概述', 1)

    doc.add_heading('3.1 评估目的', 2)
    p = doc.add_paragraph('本次数据安全风险评估旨在全面识别和评估被评估单位的网络数据安全风险状况，发现数据安全管理、数据处理活动、'
                     '数据安全技术以及个人信息保护等方面存在的风险隐患，提出针对性的风险处置建议，帮助被评估单位建立完善的数据安全管理体系，'
                     '提升数据安全防护能力，确保数据安全合规。')
    set_font(p)

    doc.add_heading('3.2 评估依据', 2)
    p = doc.add_paragraph('本次评估依据以下法律法规和标准规范进行：')
    set_font(p)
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
        p = doc.add_paragraph(law, style='List Bullet')
        set_font(p)

    doc.add_heading('3.3 评估对象和范围', 2)
    p = doc.add_paragraph('本次评估对象为被评估单位的网络数据安全状况，评估范围包括：')
    set_font(p)
    scopes = [
        '数据安全管理制度和组织架构',
        '数据处理活动（收集、存储、使用、传输、提供、公开、删除等）',
        '数据安全技术措施',
        '个人信息保护措施',
        '数据安全事件处置能力'
    ]
    for scope in scopes:
        p = doc.add_paragraph(scope, style='List Bullet')
        set_font(p)

    doc.add_heading('3.4 评估结论概要', 2)
    stats = report_data.get('risk_stats', {})
    p = doc.add_paragraph(f"本次评估共识别风险 {stats.get('total', 0)} 项，其中高风险 {stats.get('high', 0)} 项、"
                     f"中风险 {stats.get('medium', 0)} 项、低风险 {stats.get('low', 0)} 项。"
                     "主要风险集中在数据安全管理、数据处理活动、数据安全技术和个人信息保护四个维度。")
    set_font(p)

    # 四、业务系统情况
    doc.add_page_break()
    doc.add_heading('四、业务系统情况', 1)
    if report_data.get('business_systems'):
        table = doc.add_table(rows=1, cols=7)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '序号'
        hdr_cells[1].text = '系统名称'
        hdr_cells[2].text = '系统类型'
        hdr_cells[3].text = '业务功能'
        hdr_cells[4].text = '数据类型'
        hdr_cells[5].text = '用户规模'
        hdr_cells[6].text = '部署方式'

        for idx, system in enumerate(report_data['business_systems'], 1):
            row_cells = table.add_row().cells
            row_cells[0].text = str(idx)
            row_cells[1].text = system.get('name', '')
            row_cells[2].text = system.get('system_type', '')
            row_cells[3].text = system.get('business_function', '')
            row_cells[4].text = system.get('data_types', '')
            row_cells[5].text = system.get('user_scale', '')
            row_cells[6].text = system.get('deployment_mode', '')
    else:
        p = doc.add_paragraph('暂无业务系统信息')
        set_font(p)

    # 五、数据分类分级情况
    doc.add_page_break()
    doc.add_heading('五、数据分类分级情况', 1)
    if report_data.get('data_classification'):
        table = doc.add_table(rows=1, cols=8)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '序号'
        hdr_cells[1].text = '数据名称'
        hdr_cells[2].text = '数据类型'
        hdr_cells[3].text = '数据级别'
        hdr_cells[4].text = '数据量'
        hdr_cells[5].text = '涉及业务'
        hdr_cells[6].text = '涉及系统'
        hdr_cells[7].text = '处理活动'

        for idx, data in enumerate(report_data['data_classification'], 1):
            row_cells = table.add_row().cells
            row_cells[0].text = str(idx)
            row_cells[1].text = data.get('data_name', '')
            row_cells[2].text = data.get('data_type', '')
            row_cells[3].text = data.get('data_level', '')
            row_cells[4].text = data.get('data_volume', '')
            row_cells[5].text = data.get('involved_business', '')
            row_cells[6].text = data.get('involved_system', '')
            row_cells[7].text = data.get('processing_activities', '')
    else:
        p = doc.add_paragraph('暂无数据分类分级信息')
        set_font(p)

    # 5.1 数据资产调研情况
    doc.add_page_break()
    doc.add_heading('5.1 数据资产调研情况', 1)
    if report_data.get('data_asset_structured'):
        table = doc.add_table(rows=1, cols=8)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '序号'
        hdr_cells[1].text = '数据资产名称'
        hdr_cells[2].text = '数据资产类型'
        hdr_cells[3].text = '数据量级'
        hdr_cells[4].text = '存储位置'
        hdr_cells[5].text = '访问控制'
        hdr_cells[6].text = '备份策略'
        hdr_cells[7].text = '责任人'

        for idx, data in enumerate(report_data['data_asset_structured'], 1):
            row_cells = table.add_row().cells
            row_cells[0].text = str(idx)
            row_cells[1].text = data.get('asset_name', '')
            row_cells[2].text = data.get('asset_type', '')
            row_cells[3].text = data.get('data_scale', '')
            row_cells[4].text = data.get('storage_location', '')
            row_cells[5].text = data.get('access_control', '')
            row_cells[6].text = data.get('backup_strategy', '')
            row_cells[7].text = data.get('responsible_person', '')
    else:
        p = doc.add_paragraph('暂无结构化数据资产调研信息')
        set_font(p)

    # 六、数据处理活动情况
    doc.add_page_break()
    doc.add_heading('六、数据处理活动情况', 1)
    if report_data.get('data_activities'):
        table = doc.add_table(rows=1, cols=7)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '序号'
        hdr_cells[1].text = '活动类型'
        hdr_cells[2].text = '活动描述'
        hdr_cells[3].text = '涉及数据类型'
        hdr_cells[4].text = '处理目的'
        hdr_cells[5].text = '数据主体'
        hdr_cells[6].text = '安全措施'

        for idx, activity in enumerate(report_data['data_activities'], 1):
            row_cells = table.add_row().cells
            row_cells[0].text = str(idx)
            row_cells[1].text = activity.get('activity_type', '')
            row_cells[2].text = activity.get('activity_description', '')
            row_cells[3].text = activity.get('involved_data_types', '')
            row_cells[4].text = activity.get('processing_purpose', '')
            row_cells[5].text = activity.get('data_subject', '')
            row_cells[6].text = activity.get('security_measures', '')
    else:
        p = doc.add_paragraph('暂无数据处理活动信息')
        set_font(p)

    # 七、安全防护措施情况
    doc.add_page_break()
    doc.add_heading('七、安全防护措施情况', 1)
    if report_data.get('security_measures'):
        table = doc.add_table(rows=1, cols=7)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '序号'
        hdr_cells[1].text = '措施类别'
        hdr_cells[2].text = '措施名称'
        hdr_cells[3].text = '实施状态'
        hdr_cells[4].text = '实施范围'
        hdr_cells[5].text = '责任部门'
        hdr_cells[6].text = '有效性评估'

        for idx, measure in enumerate(report_data['security_measures'], 1):
            row_cells = table.add_row().cells
            row_cells[0].text = str(idx)
            row_cells[1].text = measure.get('measure_category', '')
            row_cells[2].text = measure.get('measure_name', '')
            row_cells[3].text = measure.get('implementation_status', '')
            row_cells[4].text = measure.get('implementation_scope', '')
            row_cells[5].text = measure.get('responsible_dept', '')
            row_cells[6].text = measure.get('effectiveness_evaluation', '')
    else:
        p = doc.add_paragraph('暂无安全防护措施信息')
        set_font(p)

    # 八、调研访谈情况
    doc.add_page_break()
    doc.add_heading('八、调研访谈情况', 1)
    if report_data.get('interview_results'):
        interview_stats = report_data.get('interview_stats', {})
        
        # 访谈评估统计
        doc.add_heading('8.1 访谈评估统计', 2)
        table = doc.add_table(rows=5, cols=2)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        
        stats_data = [
            ('符合', interview_stats.get('符合', 0)),
            ('部分符合', interview_stats.get('部分符合', 0)),
            ('不符合', interview_stats.get('不符合', 0)),
            ('不适用', interview_stats.get('不适用', 0))
        ]
        
        for idx, (result, count) in enumerate(stats_data):
            row_cells = table.rows[idx].cells
            row_cells[0].text = result
            row_cells[1].text = str(count)
        
        # 按大项分类统计
        doc.add_heading('8.2 按评估大项统计', 2)
        category_stats = {}
        for result in report_data['interview_results']:
            major_cat = result.get('major_category', '未分类')
            if major_cat not in category_stats:
                category_stats[major_cat] = {'符合': 0, '部分符合': 0, '不符合': 0, '不适用': 0}
            res = result.get('result', '不适用')
            if res in category_stats[major_cat]:
                category_stats[major_cat][res] += 1
        
        table = doc.add_table(rows=1, cols=5)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '评估大项'
        hdr_cells[1].text = '符合'
        hdr_cells[2].text = '部分符合'
        hdr_cells[3].text = '不符合'
        hdr_cells[4].text = '不适用'
        
        for cat, stats_dict in category_stats.items():
            row_cells = table.add_row().cells
            row_cells[0].text = cat
            row_cells[1].text = str(stats_dict.get('符合', 0))
            row_cells[2].text = str(stats_dict.get('部分符合', 0))
            row_cells[3].text = str(stats_dict.get('不符合', 0))
            row_cells[4].text = str(stats_dict.get('不适用', 0))
        
        # 不符合和部分符合的详细说明
        non_compliant_results = [r for r in report_data['interview_results'] if r.get('result') in ['不符合', '部分符合']]
        if non_compliant_results:
            doc.add_heading('8.3 不符合/部分符合项详情', 2)
            table = doc.add_table(rows=1, cols=7)
            table.style = 'Light Grid Accent 1'
            set_table_font(table, '微软雅黑', 10)
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = '序号'
            hdr_cells[1].text = '评估大项'
            hdr_cells[2].text = '评估子项'
            hdr_cells[3].text = '评估内容'
            hdr_cells[4].text = '评估结果'
            hdr_cells[5].text = '风险说明'
            hdr_cells[6].text = '备注'
            
            for idx, result in enumerate(non_compliant_results, 1):
                row_cells = table.add_row().cells
                row_cells[0].text = str(idx)
                row_cells[1].text = result.get('major_category', '')
                row_cells[2].text = result.get('sub_category', '')
                row_cells[3].text = result.get('content', '')
                row_cells[4].text = result.get('result', '')
                row_cells[5].text = result.get('risk_description', '')
                row_cells[6].text = result.get('notes', '')
    else:
        p = doc.add_paragraph('暂无调研访谈记录')
        set_font(p)

    # 九、网络数据安全风险识别
    doc.add_page_break()
    doc.add_heading('九、网络数据安全风险识别', 1)
    risks = report_data.get('risks', [])
    if risks:
        level_map_w = {'high': '高', 'medium': '中', 'low': '低', None: '未评估'}
        table = doc.add_table(rows=1, cols=6)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '序号'
        hdr_cells[1].text = '风险维度'
        hdr_cells[2].text = '风险类别'
        hdr_cells[3].text = '风险描述'
        hdr_cells[4].text = '风险等级'
        hdr_cells[5].text = '当前防护措施'

        for idx, risk in enumerate(risks, 1):
            row_cells = table.add_row().cells
            row_cells[0].text = str(idx)
            row_cells[1].text = risk.get('risk_dimension', '')
            row_cells[2].text = risk.get('risk_category', '')
            row_cells[3].text = risk.get('risk_description', '')
            row_cells[4].text = level_map_w.get(risk.get('risk_level'), '未评估')
            row_cells[5].text = risk.get('current_measures', '')
    else:
        p = doc.add_paragraph('暂无风险识别记录')
        set_font(p)

    # 十、安全事件情况
    doc.add_page_break()
    doc.add_heading('十、安全事件情况', 1)
    if report_data.get('security_incidents'):
        table = doc.add_table(rows=1, cols=7)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '序号'
        hdr_cells[1].text = '事件名称'
        hdr_cells[2].text = '事件类型'
        hdr_cells[3].text = '事件等级'
        hdr_cells[4].text = '发生时间'
        hdr_cells[5].text = '影响数据类型'
        hdr_cells[6].text = '事件结果'

        for idx, incident in enumerate(report_data['security_incidents'], 1):
            row_cells = table.add_row().cells
            row_cells[0].text = str(idx)
            row_cells[1].text = incident.get('incident_name', '')
            row_cells[2].text = incident.get('incident_type', '')
            row_cells[3].text = incident.get('incident_level', '')
            row_cells[4].text = incident.get('incident_date', '')
            row_cells[5].text = incident.get('affected_data_types', '')
            row_cells[6].text = incident.get('incident_result', '')
    else:
        p = doc.add_paragraph('暂无安全事件记录')
        set_font(p)

    # 十一、风险评估情况
    doc.add_page_break()
    doc.add_heading('十一、风险评估情况', 1)

    doc.add_heading('11.1 风险总体情况', 2)
    stats = report_data.get('risk_stats', {})
    p = doc.add_paragraph(f"本次评估共识别风险 {stats.get('total', 0)} 项，其中高风险 {stats.get('high', 0)} 项、"
                     f"中风险 {stats.get('medium', 0)} 项、低风险 {stats.get('low', 0)} 项。")
    set_font(p)

    # 按风险维度分析
    risk_by_dimension = report_data.get('risk_by_dimension', {})
    if risk_by_dimension:
        doc.add_heading('11.2 风险维度分布', 2)
        table = doc.add_table(rows=1, cols=5)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '风险维度'
        hdr_cells[1].text = '风险数量'
        hdr_cells[2].text = '高风险'
        hdr_cells[3].text = '中风险'
        hdr_cells[4].text = '低风险'

        for dim, dim_risks in risk_by_dimension.items():
            high_count = sum(1 for r in dim_risks if r.get('risk_level') == 'high')
            medium_count = sum(1 for r in dim_risks if r.get('risk_level') == 'medium')
            low_count = sum(1 for r in dim_risks if r.get('risk_level') == 'low')
            row_cells = table.add_row().cells
            row_cells[0].text = dim
            row_cells[1].text = str(len(dim_risks))
            row_cells[2].text = str(high_count)
            row_cells[3].text = str(medium_count)
            row_cells[4].text = str(low_count)

    doc.add_heading('11.3 风险详细列表', 2)
    if report_data.get('risks'):
        table = doc.add_table(rows=1, cols=9)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '序号'
        hdr_cells[1].text = '风险维度'
        hdr_cells[2].text = '风险类别'
        hdr_cells[3].text = '风险描述'
        hdr_cells[4].text = '风险等级'
        hdr_cells[5].text = '危害程度'
        hdr_cells[6].text = '可能性'
        hdr_cells[7].text = '风险分值'
        hdr_cells[8].text = '处置状态'

        level_map = {'high': '高', 'medium': '中', 'low': '低', None: '未评估'}
        status_map = {'pending': '待处理', 'in_progress': '处理中', 'completed': '已完成', None: '未处置'}

        for idx, risk in enumerate(report_data['risks'], 1):
            row_cells = table.add_row().cells
            row_cells[0].text = str(idx)
            row_cells[1].text = risk.get('risk_dimension', '')
            row_cells[2].text = risk.get('risk_category', '')
            row_cells[3].text = risk.get('risk_description', '')[:50] + '...'
            row_cells[4].text = level_map.get(risk.get('risk_level'), '未评估')
            row_cells[5].text = str(risk.get('hazard_level', 'N/A'))
            row_cells[6].text = str(risk.get('likelihood', 'N/A'))
            row_cells[7].text = str(risk.get('risk_score', 'N/A'))
            row_cells[8].text = status_map.get(risk.get('completion_status'), '未处置')

    # 十二、风险处置建议
    doc.add_page_break()
    doc.add_heading('十二、风险处置建议', 1)
    if report_data.get('risks'):
        for idx, risk in enumerate(report_data['risks'], 1):
            if risk.get('disposal_measures'):
                doc.add_heading(f"12.{idx} {risk.get('risk_category', '')}", 2)
                p = doc.add_paragraph(f"风险描述：{risk.get('risk_description', '')}")
                set_font(p)
                p = doc.add_paragraph(f"整改措施：{risk.get('disposal_measures', '')}")
                set_font(p)
                p = doc.add_paragraph(f"负责人：{risk.get('responsible_person', '未指定')}    "
                                f"完成期限：{risk.get('deadline', '未设定')}    "
                                f"优先级：{risk.get('priority', '中')}")
                set_font(p)

    # 十三、评估结论
    doc.add_page_break()
    doc.add_heading('十三、评估结论', 1)

    doc.add_heading('13.1 总体评价', 2)
    p = doc.add_paragraph('综合评估结果，被评估单位在数据安全管理、数据处理活动、数据安全技术和个人信息保护等方面存在不同程度的风险。'
                     '评估单位应高度重视数据安全风险，加快整改落实，持续完善数据安全管理体系。')
    set_font(p)

    doc.add_heading('13.2 主要发现', 2)
    p = doc.add_paragraph('本次评估发现的主要问题包括：')
    set_font(p)
    findings = [
        '数据安全管理制度体系有待完善',
        '部分数据处理活动缺乏充分的安全保护措施',
        '数据安全技术防护措施需要加强',
        '个人信息保护机制需要进一步健全'
    ]
    for finding in findings:
        p = doc.add_paragraph(finding, style='List Bullet')
        set_font(p)

    doc.add_heading('13.3 改进建议', 2)
    p = doc.add_paragraph('针对评估发现的问题，提出以下改进建议：')
    set_font(p)
    suggestions = [
        '建立完善的数据安全管理制度体系，明确数据安全责任',
        '加强数据安全技术防护措施，提升安全防护能力',
        '定期开展数据安全培训，提高全员安全意识',
        '建立数据安全事件应急响应机制，提升应急处置能力',
        '持续跟踪风险处置进度，确保整改措施落实到位',
        '定期开展数据安全风险评估，持续改进数据安全管理水平'
    ]
    for suggestion in suggestions:
        p = doc.add_paragraph(suggestion, style='List Number')
        set_font(p)

    # 十四、附件 - 佐证材料
    doc.add_page_break()
    doc.add_heading('十四、附件 - 佐证材料', 1)
    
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
                                'file_path': material.get('file_path', ''),
                                'file_size': material.get('file_size', 0),
                                'file_type': material.get('file_type', ''),
                                'upload_time': material.get('upload_time', ''),
                            })
        except Exception as e:
            print(f"获取佐证材料失败：{e}")
    
    if all_evidence:
        p = doc.add_paragraph(f'本次评估共上传佐证材料 {len(all_evidence)} 份，清单如下：')
        set_font(p)
        doc.add_paragraph()
        
        # 创建佐证材料列表
        table = doc.add_table(rows=1, cols=5)
        table.style = 'Light Grid Accent 1'
        set_table_font(table, '微软雅黑', 10)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = '序号'
        hdr_cells[1].text = '评估内容'
        hdr_cells[2].text = '文件名'
        hdr_cells[3].text = '文件大小'
        hdr_cells[4].text = '上传时间'
        
        for idx, evidence in enumerate(all_evidence, 1):
            row_cells = table.add_row().cells
            row_cells[0].text = str(idx)
            row_cells[1].text = evidence['item_content'][:50] + ('...' if len(evidence['item_content']) > 50 else '')
            row_cells[2].text = evidence['file_name']
            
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
            row_cells[3].text = size_str
            
            # 格式化上传时间
            upload_time = evidence['upload_time']
            if upload_time:
                try:
                    # 尝试解析时间
                    if isinstance(upload_time, str):
                        time_str = upload_time.replace('T', ' ')[:19]
                    else:
                        time_str = str(upload_time)[:19]
                    row_cells[4].text = time_str
                except:
                    row_cells[4].text = str(upload_time)
            else:
                row_cells[4].text = 'N/A'
    else:
        p = doc.add_paragraph('暂无佐证材料。')
        set_font(p)
    
    doc.add_paragraph()

    # 十五、签字确认
    doc.add_page_break()
    doc.add_heading('十五、签字确认', 1)
    table = doc.add_table(rows=4, cols=4)
    table.style = 'Light Grid Accent 1'
    set_table_font(table, '微软雅黑', 10)

    hdr_cells = table.rows[0].cells
    hdr_cells[0].text = '角色'
    hdr_cells[1].text = '姓名'
    hdr_cells[2].text = '签字'
    hdr_cells[3].text = '日期'

    roles = ['评估组长', '数据安全负责人', '单位负责人']
    for i, role in enumerate(roles, 1):
        cells = table.rows[i].cells
        cells[0].text = role

    # 保存文档
    doc.save(file_path)
