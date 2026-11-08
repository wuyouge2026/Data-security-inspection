import re
import json
from database import DatabaseManager

def parse_markdown_to_json(markdown_file):
    """解析Markdown文件并转换为JSON格式"""
    
    with open(markdown_file, 'r', encoding='utf-8') as f:
        content = f.read()
    
    # 提取评估项的正则表达式模式
    pattern = r'\*\*\[(\d+-\d+-\d+-\d+)\]\*\* (.+?)\n\n\| 评估对象 \| 评估结果 \| 风险等级 \|\n\|--------\|--------\|--------\|\n\| (.+?) \| (.+?) \| (.+?) \|\n\n\*\*风险说明：\*\* (.+?)\n\n\*\*解决建议：\*\*\n\n(.+?)(?=\n\n\*\*佐证材料：\*\*|\n\n\*\*备注：\*\*|\n\n---|\Z)'
    
    matches = re.finditer(pattern, content, re.DOTALL)
    
    interview_items = []
    
    for match in matches:
        item_id = match.group(1)
        content_text = match.group(2)
        assessment_object = match.group(3)
        result = match.group(4)
        risk_level = match.group(5)
        risk_description = match.group(6)
        solution = match.group(7)
        
        # 解析评估大项和评估分项
        parts = item_id.split('-')
        major_category = f"{parts[0]}. {get_major_category_name(parts[0])}"
        sub_category = f"{parts[0]}-{parts[1]}. {get_sub_category_name(parts[0], parts[1])}"
        
        # 构建访谈评估项（移除评价指标字段）
        item = {
            'ID': item_id,
            '评估大项': major_category,
            '评估分项': sub_category,
            '评估内容': content_text,
            '评估对象': assessment_object,
            '评价指标风险说明': risk_description,
            '解决建议': solution.strip()
        }
        
        interview_items.append(item)
    
    return interview_items

def get_major_category_name(code):
    """获取评估大项名称"""
    categories = {
        '1': '数据安全管理',
        '2': '数据处理活动',
        '3': '数据安全技术',
        '4': '个人信息保护'
    }
    return categories.get(code, f'评估大项{code}')

def get_sub_category_name(major_code, sub_code):
    """获取评估分项名称"""
    sub_categories = {
        '1': {
            '1': '安全管理制度',
            '2': '安全组织机构',
            '3': '数据资产管理',
            '4': '合作方及外包人员管理',
            '5': '数据安全事件管理',
            '6': '数据安全开发管理',
            '7': '云环境数据安全管理'
        },
        '2': {
            '1': '数据收集',
            '2': '数据存储',
            '3': '数据使用和加工',
            '4': '数据传输',
            '5': '数据提供',
            '6': '数据公开',
            '7': '数据删除',
            '8': '数据出境'
        },
        '3': {
            '1': '数据安全技术措施',
            '2': '数据安全技术管理',
            '3': '数据安全技术运维'
        },
        '4': {
            '1': '个人信息收集',
            '2': '个人信息存储',
            '3': '个人信息使用',
            '4': '个人信息提供',
            '5': '个人信息公开',
            '6': '个人信息删除',
            '7': '个人信息主体权利'
        }
    }
    return sub_categories.get(major_code, {}).get(sub_code, f'评估分项{sub_code}')

def main():
    # 文件路径
    markdown_file = r'D:\Thinkpad\Desktop\DSRAv2.0\WorkBuddy\数据安全风险评估过程记录v1.0.md'
    
    print("正在解析Markdown文件...")
    
    # 解析Markdown文件
    interview_items = parse_markdown_to_json(markdown_file)
    
    print(f"成功解析 {len(interview_items)} 个评估项")
    
    # 保存为JSON文件
    json_file = 'interview_items_from_markdown.json'
    with open(json_file, 'w', encoding='utf-8') as f:
        json.dump(interview_items, f, ensure_ascii=False, indent=2)
    
    print(f"已保存为JSON文件: {json_file}")
    
    # 导入到数据库
    print("正在导入到数据库...")
    db = DatabaseManager()
    count = db.import_interview_items(json_file)
    
    print(f"成功导入 {count} 条访谈评估项到数据库")

if __name__ == "__main__":
    main()
