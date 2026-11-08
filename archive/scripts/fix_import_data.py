"""修复导入数据，添加分类映射"""
import json
from database import DatabaseManager

# 创建分类映射
category_mapping = {
    '1-1': ('数据安全管理', '安全管理制度'),
    '1-2': ('数据安全管理', '安全组织机构'),
    '1-3': ('数据安全管理', '人员安全管理'),
    '1-4': ('数据安全管理', '分类分级管理'),
    '1-5': ('数据安全管理', '合作外包管理'),
    '1-6': ('数据安全管理', '安全威胁和应急管理'),
    '1-7': ('数据安全管理', '开发运维管理'),
    '2-1': ('数据处理活动', '收集'),
    '2-2': ('数据处理活动', '存储'),
    '2-3': ('数据处理活动', '使用和加工'),
    '2-4': ('数据处理活动', '传输'),
    '2-5': ('数据处理活动', '提供'),
    '2-6': ('数据处理活动', '公开'),
    '2-7': ('数据处理活动', '删除'),
    '2-8': ('数据处理活动', '出境'),
    '3-1': ('数据安全技术', '网络安全防护'),
    '3-2': ('数据安全技术', '身份鉴别与访问控制'),
    '3-3': ('数据安全技术', '监测预警'),
    '3-4': ('数据安全技术', '数据脱敏'),
    '3-5': ('数据安全技术', '数据防泄漏'),
    '3-6': ('数据安全技术', '数据接口安全'),
    '3-7': ('数据安全技术', '数据备份恢复'),
    '3-8': ('数据安全技术', '安全审计'),
    '4-1': ('个人信息保护', '处理基本原则'),
    '4-2': ('个人信息保护', '告知同意'),
    '4-3': ('个人信息保护', '个人信息处理'),
    '4-4': ('个人信息保护', '敏感个人信息处理'),
    '4-5': ('个人信息保护', '主体权利保障'),
    '4-6': ('个人信息保护', '安全义务'),
    '4-7': ('个人信息保护', '投诉举报'),
    '4-8': ('个人信息保护', '大型网络平台额外要求'),
    '4-9': ('个人信息保护', '其他'),
}

# 初始化数据库
db = DatabaseManager()

# 导入访谈数据
json_file = 'C:/Users/常远芃/WorkBuddy/20260321162800/interview_data.json'

print(f'正在从 {json_file} 导入数据...')

with open(json_file, 'r', encoding='utf-8') as f:
    items = json.load(f)

# 先清空现有数据
conn = db._get_connection()
cursor = conn.cursor()
cursor.execute('DELETE FROM interview_items')
conn.commit()
conn.close()

# 导入数据并补充分类信息
imported_count = 0
for item in items:
    try:
        # 从 item_code 提取分类
        item_code = item.get('ID', '')
        code_prefix = item_code[:3]  # 取前3位，如 '1-1'

        # 获取分类信息
        major_category = item.get('评估大项')
        sub_category = item.get('评估分项')

        # 如果没有，从映射中获取
        if not major_category and code_prefix in category_mapping:
            major_category, sub_category = category_mapping[code_prefix]

        # 插入数据库
        conn = db._get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR REPLACE INTO interview_items
            (item_code, major_category, sub_category, content, indicator,
             assessment_object, risk_description, solution)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            item.get('ID'),
            major_category,
            sub_category,
            item.get('评估内容'),
            item.get('评价指标'),
            item.get('评估对象'),
            item.get('评价指标风险说明'),
            item.get('解决建议')
        ))
        conn.commit()
        conn.close()

        imported_count += 1
    except Exception as e:
        print(f"导入项 {item.get('ID')} 失败: {e}")
        continue

print(f'[OK] 成功导入 {imported_count} 条访谈评估项')

# 验证导入
items = db.get_interview_items()
print(f'\n验证结果:')
print(f'  总计: {len(items)} 条')

categories = set(item['major_category'] for item in items if item['major_category'])
print(f'  评估大项: {sorted(categories)}')

# 统计每个大项的记录数
for cat in sorted(categories):
    count = sum(1 for item in items if item['major_category'] == cat)
    print(f'  - {cat}: {count} 条')

# 显示前5条
print(f'\n前5条记录:')
for i, item in enumerate(items[:5], 1):
    print(f'  {i}. [{item["item_code"]}] {item["indicator"][:50]}...')
    print(f'     大项: {item["major_category"]}, 分项: {item["sub_category"]}')
