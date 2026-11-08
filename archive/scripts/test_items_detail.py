"""测试访谈项详细数据"""
from database import DatabaseManager

db = DatabaseManager()

# 测试获取访谈项
items = db.get_interview_items()
print(f"总共 {len(items)} 条访谈项\n")

# 显示前5条
print("前5条访谈项:")
for i, item in enumerate(items[:5], 1):
    print(f"  {i}. item_code={item['item_code']}, major_category={item['major_category']}, sub_category={item['sub_category']}")
    print(f"     indicator={item['indicator'][:50] if item['indicator'] else 'N/A'}...")
