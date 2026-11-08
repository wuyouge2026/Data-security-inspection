from database import DatabaseManager

def check_interview_data():
    """检查访谈评估数据"""
    db = DatabaseManager()
    
    # 检查数据库连接
    print("正在检查数据库连接...")
    
    # 查询评估大项
    conn = db._get_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT DISTINCT major_category FROM interview_items WHERE major_category IS NOT NULL AND major_category != '' ORDER BY major_category")
    categories = cursor.fetchall()
    
    print(f"\n评估大项总数: {len(categories)}")
    
    if categories:
        print("\n评估大项列表:")
        for cat in categories:
            print(f"   - {cat['major_category']}")
            
            # 查询每个大项下的评估项数量
            cursor.execute("SELECT COUNT(*) FROM interview_items WHERE major_category = ?", (cat['major_category'],))
            count = cursor.fetchone()[0]
            print(f"     包含 {count} 个评估项")
    else:
        print("数据库中没有评估大项数据")
    
    # 查询总数据量
    cursor.execute("SELECT COUNT(*) FROM interview_items")
    total_count = cursor.fetchone()[0]
    print(f"\n总评估项数量: {total_count}")
    
    conn.close()

if __name__ == "__main__":
    check_interview_data()
