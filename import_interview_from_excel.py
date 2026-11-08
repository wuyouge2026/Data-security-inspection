import openpyxl
import sqlite3
import sys

# Excel文件路径
excel_path = r'C:\Users\常远芃\WorkBuddy\20260321162800\SFSS-DSRA-R0003 数据安全风险评估过程记录v1.0.xlsx'

try:
    # 加载Excel文件
    wb = openpyxl.load_workbook(excel_path, data_only=True)
    
    print(f"Excel文件: {excel_path}")
    print(f"Sheet数量: {len(wb.sheetnames)}")
    print(f"Sheet列表: {wb.sheetnames}")
    
    # 读取第二个sheet的数据（数据安全风险评估访谈）
    ws = wb[wb.sheetnames[1]]
    print(f"\n正在读取Sheet: {wb.sheetnames[1]}")
    print(f"行数: {ws.max_row}, 列数: {ws.max_column}")
    
    # 提取评估大项数据
    interview_items = []
    
    for i, row in enumerate(ws.iter_rows(values_only=True)):
        if i < 1:  # 跳过表头
            continue
            
        if row and len(row) >= 4 and row[0]:
            item = {
                "ID": str(row[0]) if row[0] else "",
                "评估大项": str(row[1]) if len(row) > 1 and row[1] else "",
                "评估分项": str(row[2]) if len(row) > 2 and row[2] else "",
                "评估内容": str(row[3]) if len(row) > 3 and row[3] else "",
                "评估对象": str(row[5]) if len(row) > 5 and row[5] else "",
                "评估结果": str(row[6]) if len(row) > 6 and row[6] else "",
                "风险等级": str(row[7]) if len(row) > 7 and row[7] else "",
                "风险说明": str(row[9]) if len(row) > 9 and row[9] else "",
                "解决建议": str(row[10]) if len(row) > 10 and row[10] else ""
            }
            interview_items.append(item)
    
    print(f"\n提取到 {len(interview_items)} 条评估大项数据")
    
    # 显示前5条数据
    print("\n前5条数据预览:")
    for i, item in enumerate(interview_items[:5]):
        print(f"{i+1}. {item['ID']} - {item['评估大项']} - {item['评估内容']}")
    
    # 导入到数据库
    conn = sqlite3.connect('data/dsra.db')
    cursor = conn.cursor()
    
    try:
        # 清空现有数据
        cursor.execute("DELETE FROM interview_items")
        print(f"\n已清空现有评估大项数据")
        
        # 导入新数据
        imported_count = 0
        for item in interview_items:
            try:
                cursor.execute('''
                    INSERT INTO interview_items
                    (item_code, major_category, sub_category, content, indicator,
                     assessment_object, risk_description, solution)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    item.get('ID'),
                    item.get('评估大项'),
                    item.get('评估分项'),
                    item.get('评估内容'),
                    item.get('评估内容'),  # 使用评估内容作为评价指标
                    item.get('评估对象'),
                    item.get('风险说明'),
                    item.get('解决建议')
                ))
                imported_count += 1
            except Exception as e:
                print(f"导入项 {item.get('ID')} 失败: {e}")
                continue

        conn.commit()
        print(f"成功导入 {imported_count} 条评估大项数据")
        
        # 统计评估大项
        cursor.execute("SELECT DISTINCT major_category FROM interview_items WHERE major_category IS NOT NULL AND major_category != '' ORDER BY major_category")
        categories = cursor.fetchall()
        print(f"\n评估大项数量: {len(categories)}")
        print("评估大项列表:")
        for cat in categories:
            print(f"- {cat[0]}")
            
    except Exception as e:
        conn.rollback()
        print(f"导入数据失败: {e}")
    finally:
        conn.close()
        
except Exception as e:
    print(f"读取Excel文件失败: {e}")
    sys.exit(1)
