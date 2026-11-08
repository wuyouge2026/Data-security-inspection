# -*- coding: utf-8 -*-
"""
清除软件项目信息脚本
删除所有项目及其关联数据
"""

import sqlite3
import os

def clear_all_projects():
    """清除所有项目信息"""
    db_path = os.path.join(os.path.dirname(__file__), "data", "dsra.db")
    
    if not os.path.exists(db_path):
        print(f"数据库文件不存在: {db_path}")
        return
    
    print(f"连接数据库: {db_path}")
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    cursor = conn.cursor()
    
    try:
        # 获取项目数量
        cursor.execute("SELECT COUNT(*) as count FROM projects")
        project_count = cursor.fetchone()[0]
        
        if project_count == 0:
            print("当前没有项目数据")
            return
        
        print(f"当前项目数量: {project_count}")
        
        # 确认删除
        print("\n将删除以下数据:")
        print("- 所有项目信息")
        print("- 评估团队数据")
        print("- 业务系统数据")
        print("- 数据分类分级数据")
        print("- 数据处理活动数据")
        print("- 安全防护措施数据")
        print("- 安全事件数据")
        print("- 风险识别数据")
        print("- 风险分析数据")
        print("- 风险处置数据")
        print("- 访谈记录数据")
        print("- 访谈评估结果")
        print("- 佐证材料")
        print("- 报告历史")
        print("- 数据资产调研数据")
        print("\n此操作不可恢复！")
        
        # 删除所有项目（由于设置了 ON DELETE CASCADE，关联数据会自动删除）
        cursor.execute("DELETE FROM projects")
        
        # 提交事务
        conn.commit()
        
        print("\n✓ 所有项目信息已清除")
        
        # 显示剩余数据统计
        cursor.execute("SELECT COUNT(*) as count FROM projects")
        remaining = cursor.fetchone()[0]
        print(f"剩余项目数量: {remaining}")
        
    except Exception as e:
        conn.rollback()
        print(f"\n✗ 清除失败: {e}")
    finally:
        conn.close()

if __name__ == "__main__":
    clear_all_projects()
