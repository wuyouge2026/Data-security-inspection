from database import DatabaseManager

def check_projects():
    """检查项目数据"""
    db = DatabaseManager()
    
    conn = db._get_connection()
    cursor = conn.cursor()
    
    # 查询项目数据
    cursor.execute("SELECT * FROM projects")
    projects = cursor.fetchall()
    
    print(f"项目总数: {len(projects)}")
    
    if projects:
        print("\n项目列表:")
        for project in projects:
            print(f"   ID: {project['id']}")
            print(f"   名称: {project['name']}")
            print(f"   组织: {project['organization']}")
            print(f"   状态: {project['status']}")
            print(f"   创建时间: {project['created_at']}")
            print()
    else:
        print("数据库中没有项目数据")
    
    conn.close()

if __name__ == "__main__":
    check_projects()
