import openpyxl
import sys

# Excel文件路径
excel_path = r'C:\Users\常远芃\WorkBuddy\20260321162800\SFSS-DSRA-R0003 数据安全风险评估过程记录v1.0.xlsx'

try:
    # 加载Excel文件
    wb = openpyxl.load_workbook(excel_path, data_only=True)
    
    print(f"Excel文件: {excel_path}")
    print(f"Sheet数量: {len(wb.sheetnames)}")
    print(f"Sheet列表: {wb.sheetnames}")
    print("\n" + "="*60)
    
    # 读取每个sheet的数据
    for sheet_name in wb.sheetnames:
        ws = wb[sheet_name]
        print(f"\nSheet: {sheet_name}")
        print(f"行数: {ws.max_row}, 列数: {ws.max_column}")
        
        # 读取前20行数据
        print("前20行数据:")
        for i, row in enumerate(ws.iter_rows(values_only=True)):
            if i >= 20:
                break
            print(f"  行{i}: {row}")
        
        print("-"*60)
    
except Exception as e:
    print(f"读取Excel文件失败: {e}")
    sys.exit(1)
