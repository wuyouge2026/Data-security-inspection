from database import DatabaseManager

def verify_imported_data():
    """验证导入的数据"""
    db = DatabaseManager()
    
    # 获取所有访谈评估项
    items = db.get_interview_items()
    total_count = len(items)
    
    print(f"数据库中访谈评估项总数: {total_count}")
    
    # 显示前5条数据
    print("\n前5条数据:")
    for i, item in enumerate(items[:5], 1):
        print(f"\n{i}. ID: {item['id']}")
        print(f"   评估代码: {item['item_code']}")
        print(f"   评估大项: {item['major_category']}")
        print(f"   评估分项: {item['sub_category']}")
        print(f"   评估内容: {item['content']}")
    
    # 统计各评估大项的数量
    category_counts = {}
    for item in items:
        category = item['major_category']
        if category not in category_counts:
            category_counts[category] = 0
        category_counts[category] += 1
    
    print("\n各评估大项数量:")
    for category, count in category_counts.items():
        print(f"   {category}: {count}")

if __name__ == "__main__":
    verify_imported_data()
