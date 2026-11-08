"""测试评估大项数据"""
from database import DatabaseManager

db = DatabaseManager()

# 测试获取访谈项
items = db.get_interview_items()
print(f"总共 {len(items)} 条访谈项")

# 提取评估大项
categories = sorted(set(item['major_category'] for item in items if item['major_category']))
print(f"\n评估大项列表 ({len(categories)} 个):")
for i, cat in enumerate(categories, 1):
    count = sum(1 for item in items if item['major_category'] == cat)
    print(f"  {i}. {cat} ({count} 条)")
