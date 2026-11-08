"""测试 get_interview_items 方法"""
from database import DatabaseManager

# 创建数据库管理器
db = DatabaseManager()

# 测试获取所有访谈项
print("测试1: 获取所有访谈项")
items = db.get_interview_items()
print(f"访谈项总数: {len(items) if items else 0}")

if items and len(items) > 0:
    print(f"第一个访谈项: {items[0]}")
    print()

    # 测试按评估大项筛选
    print("测试2: 按评估大项筛选")
    categories = set(item['major_category'] for item in items if item.get('major_category'))
    print(f"评估大项: {sorted(categories)}")

    if categories:
        category = sorted(categories)[0]
        filtered = db.get_interview_items(major_category=category)
        print(f"大项 '{category}' 下的访谈项: {len(filtered)} 条")
else:
    print("数据库中暂无访谈项数据,需要先导入")

print("\n测试完成!")
