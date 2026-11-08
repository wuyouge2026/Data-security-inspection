import pandas as pd
from openpyxl import load_workbook

# 文件路径
file_path = r'D:\Thinkpad\Desktop\DSRAv2.0\WorkBuddy\数据安全风险评估过程记录v1.0.xlsx'

print(f"正在读取文件: {file_path}")
print("=" * 80)

try:
    # 使用pandas读取Excel文件
    df = pd.read_excel(file_path)
    print(f"成功读取文件")
    print(f"数据形状: {df.shape}")
    print(f"列名: {list(df.columns)}")
    print("")
    
    # 显示前5行数据
    print("前5行数据:")
    print(df.head())
    print("")
    
    # 显示所有数据（如果数据量不大）
    if len(df) <= 50:
        print("完整数据:")
        print(df)
    else:
        print(f"数据行数较多 ({len(df)}行)，仅显示前50行:")
        print(df.head(50))
        
except Exception as e:
    print(f"读取文件失败: {e}")
    print("\n尝试使用openpyxl读取...")
    
    try:
        wb = load_workbook(file_path)
        sheets = wb.sheetnames
        print(f"工作表名称: {sheets}")
        
        for sheet_name in sheets:
            sheet = wb[sheet_name]
            print(f"\n工作表: {sheet_name}")
            print(f"最大行: {sheet.max_row}, 最大列: {sheet.max_column}")
            
            # 读取前几行数据
            for row in sheet.iter_rows(min_row=1, max_row=10, values_only=True):
                print(row)
                
    except Exception as e2:
        print(f"openpyxl读取失败: {e2}")
