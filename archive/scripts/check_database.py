"""检查数据库状态"""
import sqlite3
import os

db_path = "dsra_assessment.db"

if os.path.exists(db_path):
    print(f"数据库文件存在: {db_path}")
    print(f"数据库大小: {os.path.getsize(db_path)} 字节")
    print()

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # 检查所有表
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = cursor.fetchall()
    print(f"数据库表数量: {len(tables)}")
    print("表列表:")
    for table in tables:
        print(f"  - {table[0]}")
    print()

    # 检查用户表
    cursor.execute("SELECT COUNT(*) FROM users")
    user_count = cursor.fetchone()[0]
    print(f"用户数量: {user_count}")

    cursor.execute("SELECT id, username FROM users")
    users = cursor.fetchall()
    print("用户列表:")
    for user in users:
        print(f"  ID: {user[0]}, 用户名: {user[1]}")
    print()

    # 检查项目表
    cursor.execute("SELECT COUNT(*) FROM projects")
    project_count = cursor.fetchone()[0]
    print(f"项目数量: {project_count}")
    print()

    # 检查访谈项表
    cursor.execute("SELECT COUNT(*) FROM interview_items")
    interview_count = cursor.fetchone()[0]
    print(f"访谈项数量: {interview_count}")

    cursor.execute("SELECT category, COUNT(*) as cnt FROM interview_items GROUP BY category ORDER BY cnt DESC")
    category_counts = cursor.fetchall()
    print("访谈项分类统计:")
    for cat, cnt in category_counts:
        print(f"  {cat}: {cnt} 条")
    print()

    # 检查评估大项表
    cursor.execute("SELECT COUNT(*) FROM assessment_categories")
    cat_count = cursor.fetchone()[0]
    print(f"评估大项数量: {cat_count}")

    cursor.execute("SELECT name FROM assessment_categories")
    categories = cursor.fetchall()
    print("评估大项列表:")
    for cat in categories:
        print(f"  - {cat[0]}")

    conn.close()
else:
    print(f"数据库文件不存在: {db_path}")
