# -*- coding: utf-8 -*-
"""
测试 Word 导出功能
"""

import os
from datetime import datetime
from docx import Document
from docx.shared import Pt
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn

# 测试文件名（包含可能的非法字符）
test_report_name = "重庆小贷数据安全风险评估_数据安全风险评估报告_20260330"

# 清理文件名
invalid_chars = ['<', '>', ':', '"', '/', '\\', '|', '?', '*']
clean_name = test_report_name
for char in invalid_chars:
    clean_name = clean_name.replace(char, '_')
clean_name = clean_name.strip()

file_path = f"D:/Thinkpad/Desktop/{clean_name}.docx"
print(f"测试文件路径：{file_path}")

try:
    # 创建简单的 Word 文档
    doc = Document()
    
    # 添加标题
    title = doc.add_heading('测试报告', 0)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    
    # 添加内容
    doc.add_paragraph(f"报告名称：{test_report_name}")
    doc.add_paragraph(f"生成时间：{datetime.now()}")
    doc.add_paragraph("这是一个测试文档，用于验证导出功能是否正常。")
    
    # 保存文档
    doc.save(file_path)
    
    print(f"✓ 文档成功保存到：{file_path}")
    print(f"✓ 文件大小：{os.path.getsize(file_path)} 字节")
    
except PermissionError as e:
    print(f"✗ 权限错误：{e}")
    print("  可能原因：")
    print("  1. 文件已被其他程序打开")
    print("  2. 没有写入权限")
    print("  3. 路径不存在")
except Exception as e:
    print(f"✗ 导出失败：{e}")

print("\n测试完成！")
