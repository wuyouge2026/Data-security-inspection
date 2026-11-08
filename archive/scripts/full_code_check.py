# -*- coding: utf-8 -*-
"""
全面代码检查脚本
"""

import os
import re
import sys

def check_file(filepath):
    """检查单个文件"""
    issues = []
    
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    except Exception as e:
        return [f"无法读取文件：{e}"]
    
    # 检查 db_manager 属性引用错误
    for i, line in enumerate(lines, 1):
        # 跳过注释
        if line.strip().startswith('#'):
            continue
            
        # 检查错误的 db_manager 引用（在 widget 中应该是 self.db）
        if 'self.db_manager' in line and 'interview_item_widget.py' not in filepath:
            # 检查是否在 __init__ 中赋值
            if 'self.db_manager = ' not in line:
                issues.append(f"行 {i}: 可能使用了未定义的 self.db_manager: {line.strip()}")
        
        # 检查未关闭的数据库连接
        if '_get_connection()' in line and 'self.db.' in line:
            # 查看后续 10 行是否有_close_conn
            found_close = False
            for j in range(i, min(i+10, len(lines))):
                if '_close_conn' in lines[j-1]:
                    found_close = True
                    break
            if not found_close:
                issues.append(f"行 {i}: 数据库连接可能未关闭：{line.strip()}")
    
    return issues

def main():
    """主函数"""
    print("=" * 60)
    print("代码全面检查")
    print("=" * 60)
    
    ui_dir = r"ui"
    all_issues = []
    
    # 检查所有 UI 文件
    for filename in os.listdir(ui_dir):
        if filename.endswith('.py') and not filename.startswith('__'):
            filepath = os.path.join(ui_dir, filename)
            print(f"\n检查 {filename}...")
            issues = check_file(filepath)
            if issues:
                print(f"  发现 {len(issues)} 个问题:")
                for issue in issues:
                    print(f"    - {issue}")
                all_issues.extend([(filename, issue) for issue in issues])
            else:
                print(f"  ✓ 没有问题")
    
    print("\n" + "=" * 60)
    print(f"检查完成！共发现 {len(all_issues)} 个问题")
    print("=" * 60)
    
    if all_issues:
        print("\n问题汇总:")
        for filename, issue in all_issues:
            print(f"  {filename}: {issue}")
        return 1
    else:
        print("\n✓ 所有代码检查通过！")
        return 0

if __name__ == '__main__':
    sys.exit(main())
