from database import DatabaseManager

def test_assessment_categories():
    """测试评估大项加载功能"""
    db = DatabaseManager()
    
    # 获取所有访谈评估项
    items = db.get_interview_items()
    print(f"总评估项数量: {len(items)}")
    
    # 获取评估大项
    categories = {}
    for item in items:
        category = item.get('major_category')
        if category:
            if category not in categories:
                categories[category] = []
            categories[category].append(item)
    
    print(f"\n评估大项数量: {len(categories)}")
    
    if categories:
        print("\n评估大项列表:")
        for category, items_list in categories.items():
            print(f"   {category}: {len(items_list)}个评估项")
            
            # 显示每个大项的前几个评估项
            print("   示例评估项:")
            for i, item in enumerate(items_list[:2], 1):
                print(f"      {i}. {item.get('item_code')} - {item.get('content')[:50]}...")
            print()
    
    # 测试按大项查询
    print("\n测试按大项查询:")
    for category in list(categories.keys())[:2]:
        filtered_items = db.get_interview_items(major_category=category)
        print(f"   查询 '{category}' 得到 {len(filtered_items)} 个评估项")

if __name__ == "__main__":
    test_assessment_categories()
