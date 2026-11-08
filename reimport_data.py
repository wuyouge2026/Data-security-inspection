"""重新导入访谈数据"""
import json
from database import DatabaseManager
import os

# 初始化数据库
db = DatabaseManager()

# 导入访谈数据
json_file = 'C:/Users/常远芃/WorkBuddy/20260321162800/interview_data.json'

if os.path.exists(json_file):
    print(f'正在导入访谈数据: {json_file}')

    # 先清空现有数据
    conn = db._get_connection()
    cursor = conn.cursor()
    cursor.execute('DELETE FROM interview_items')
    conn.commit()
    conn.close()
    print('已清空现有数据')

    # 读取JSON文件
    with open(json_file, 'r', encoding='utf-8') as f:
        items = json.load(f)

    print(f'JSON文件中共有 {len(items)} 条记录')

    # 导入数据
    count = db.import_interview_items(json_file)
    print(f'[OK] 成功导入 {count} 条访谈评估项')

    # 验证导入
    items = db.get_interview_items()
    print(f'\n验证结果:')
    print(f'  总计: {len(items)} 条')

    categories = set(item['major_category'] for item in items if item['major_category'])
    print(f'  评估大项: {categories}')
    print(f'  评估大项数量: {len(categories)}')

    # 显示前5条
    print(f'\n前5条记录:')
    for i, item in enumerate(items[:5], 1):
        print(f'  {i}. [{item["item_code"]}] {item["indicator"][:50]}...')
        print(f'     大项: {item["major_category"]}, 分项: {item["sub_category"]}')
else:
    print(f'错误: 文件不存在 {json_file}')
