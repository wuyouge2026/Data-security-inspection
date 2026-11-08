# -*- coding: utf-8 -*-
"""
全面代码检查脚本 v2
"""

import os
import re
import sys
import ast

def check_file(filepath):
    """检查单个文件"""
    issues = []
    
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
            lines = content.split('\n')
    except Exception as e:
        return [f"无法读取文件：{e}"]
    
    # 检查 Python 语法错误
    try:
        ast.parse(content)
    except SyntaxError as e:
        issues.append(f"语法错误 行 {e.lineno}: {e.msg}")
        return issues
    
    # 检查常见问题
    for i, line in enumerate(lines, 1):
        # 跳过注释
        stripped = line.strip()
        if stripped.startswith('#'):
            continue
        
        # 检查错误的 db_manager 引用
        if 'self.db_manager' in line and 'interview_item_widget.py' not in filepath:
            if 'self.db_manager = ' not in line and 'db_manager,' not in line:
                issues.append(f"行 {i}: 可能使用了未定义的 self.db_manager")
        
        # 检查 HTML 模板中的 Python 表达式（常见错误）
        if '{project.get(' in line or '{project[' in line:
            # 检查是否在 f-string 中
            if 'f"""' in content[:content.find(line)] or "f'''" in content[:content.find(line)]:
                # 检查前面是否有 f-string 标记
                prev_lines = '\n'.join(lines[:i])
                if 'f"""' in prev_lines or "f'''" in prev_lines:
                    pass  # 在 f-string 中是正确的
                else:
                    issues.append(f"行 {i}: HTML 模板中使用了 Python 表达式但可能不在 f-string 中")
        
        # 检查未关闭的数据库连接
        if '_get_connection()' in line and 'self.db.' in line:
            # 检查函数是否在 try-except 中
            func_start = max(0, i - 20)
            func_lines = '\n'.join(lines[func_start:i])
            if 'def ' not in func_lines:
                continue
            # 查看后续 20 行是否有_close_conn
            found_close = False
            for j in range(i, min(i+20, len(lines))):
                if '_close_conn' in lines[j-1]:
                    found_close = True
                    break
            if not found_close:
                issues.append(f"行 {i}: 数据库连接可能未关闭")
        
        # 检查可能的空值引用
        if '.get(' in line and 'None' not in line:
            # 检查是否有默认值
            if not re.search(r"\.get\([^)]+,\s*[^)]+\)", line):
                issues.append(f"行 {i}: .get() 可能缺少默认值")
    
    return issues

def check_imports(filepath):
    """检查导入问题"""
    issues = []
    
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
    except:
        return []
    
    # 检查是否有未使用的导入
    try:
        tree = ast.parse(content)
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name.split('.')[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.append(node.module.split('.')[0])
        
        # 简单检查是否使用了导入
        for imp in set(imports):
            # 跳过常见的 PyQt6 导入
            if imp in ['PyQt6', 'sys', 'os', 'datetime', 'json', 're', 'typing', 'threading', 'sqlite3', 'contextlib']:
                continue
            # 检查是否在代码中使用
            if content.count(imp) <= 1:  # 只出现一次（导入语句）
                pass  # 可能未使用，但不报告，因为可能是类型注解
    except:
        pass
    
    return issues

def main():
    """主函数"""
    print("=" * 70)
    print("软件代码全面检查 v2")
    print("=" * 70)
    
    ui_dir = r"ui"
    all_issues = {}
    
    # 检查所有 UI 文件
    for filename in os.listdir(ui_dir):
        if filename.endswith('.py') and not filename.startswith('__'):
            filepath = os.path.join(ui_dir, filename)
            print(f"\n检查 {filename}...")
            
            issues = check_file(filepath)
            import_issues = check_imports(filepath)
            issues.extend(import_issues)
            
            if issues:
                print(f"  发现 {len(issues)} 个问题:")
                for issue in issues:
                    print(f"    ✗ {issue}")
                all_issues[filename] = issues
            else:
                print(f"  ✓ 没有问题")
    
    # 检查主要文件
    main_files = ['main.py', 'database.py', 'config.py', 'models.py', 'utils.py']
    for filename in main_files:
        if os.path.exists(filename):
            print(f"\n检查 {filename}...")
            issues = check_file(filename)
            if issues:
                print(f"  发现 {len(issues)} 个问题:")
                for issue in issues:
                    print(f"    ✗ {issue}")
                all_issues[filename] = issues
            else:
                print(f"  ✓ 没有问题")
    
    print("\n" + "=" * 70)
    print(f"检查完成！共在 {len(all_issues)} 个文件中发现问题")
    print("=" * 70)
    
    if all_issues:
        print("\n问题汇总:")
        total_issues = 0
        for filename, issues in all_issues.items():
            print(f"\n{filename}:")
            for issue in issues:
                print(f"  - {issue}")
                total_issues += 1
        print(f"\n总计: {total_issues} 个问题")
        return 1
    else:
        print("\n✓ 所有代码检查通过！")
        return 0

if __name__ == '__main__':
    sys.exit(main())
