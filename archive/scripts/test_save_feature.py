# -*- coding: utf-8 -*-
"""
测试基础信息保存功能
"""

import sys
import os

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import DatabaseManager

def test_save_project():
    """测试项目保存"""
    print("=" * 60)
    print("测试基础信息保存功能")
    print("=" * 60)
    
    # 初始化数据库
    db = DatabaseManager()
    # DatabaseManager 在初始化时已经自动创建表结构
    
    # 测试 1: 检查 projects 表结构
    print("\n1. 检查 projects 表结构...")
    try:
        conn = db._get_connection()
        cursor = conn.cursor()
        cursor.execute("PRAGMA table_info(projects)")
        columns = cursor.fetchall()
        print(f"   [OK] projects 表包含 {len(columns)} 个字段:")
        for col in columns:
            print(f"      - {col[1]} ({col[2]})")
        db._close_conn(conn)
    except Exception as e:
        print(f"   [ERROR] 检查失败：{e}")
        return
    
    # 测试 2: 尝试创建一个测试项目
    print("\n2. 创建测试项目...")
    try:
        conn = db._get_connection()
        cursor = conn.cursor()
        
        # 检查是否有必填字段为空
        cursor.execute('''
            INSERT INTO projects (
                name, organization, status, created_at
            ) VALUES (?, ?, ?, CURRENT_TIMESTAMP)
        ''', ('测试项目', '测试单位', 'active'))
        
        project_id = cursor.lastrowid
        conn.commit()
        db._close_conn(conn)
        
        print(f"   [OK] 项目创建成功，ID: {project_id}")
        
        # 验证项目是否存在
        conn = db._get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM projects WHERE id = ?", (project_id,))
        project = cursor.fetchone()
        db._close_conn(conn)
        
        if project:
            print(f"   [OK] 项目验证成功")
            print(f"      项目名称：{project['name']}")
            print(f"      单位名称：{project['organization']}")
            print(f"      状态：{project['status']}")
        else:
            print(f"   [ERROR] 项目验证失败")
            
    except Exception as e:
        print(f"   [ERROR] 创建失败：{e}")
        import traceback
        traceback.print_exc()
        return
    
    # 测试 3: 尝试更新项目
    print("\n3. 更新测试项目...")
    try:
        conn = db._get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            UPDATE projects SET
                name = ?, organization = ?, organization_code = ?,
                address = ?, contact_person = ?, contact_phone = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (
            '更新后的测试项目',
            '更新后的单位',
            'TEST001',
            '测试地址',
            '张三',
            '13800138000',
            project_id
        ))
        
        conn.commit()
        db._close_conn(conn)
        
        print(f"   [OK] 项目更新成功")
        
        # 验证更新
        conn = db._get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM projects WHERE id = ?", (project_id,))
        project = cursor.fetchone()
        db._close_conn(conn)
        
        if project:
            print(f"   [OK] 更新验证成功")
            print(f"      项目名称：{project['name']}")
            print(f"      单位名称：{project['organization']}")
            print(f"      单位代码：{project['organization_code']}")
        else:
            print(f"   [ERROR] 更新验证失败")
            
    except Exception as e:
        print(f"   [ERROR] 更新失败：{e}")
        import traceback
        traceback.print_exc()
    
    print("\n" + "=" * 60)
    print("测试完成！")
    print("=" * 60)

if __name__ == "__main__":
    test_save_project()
