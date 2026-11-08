from database import DatabaseManager
from datetime import datetime

def create_test_project():
    """创建测试项目"""
    db = DatabaseManager()
    
    conn = db._get_connection()
    cursor = conn.cursor()
    
    # 创建测试项目
    project_data = {
        'name': '测试项目',
        'organization': '测试组织',
        'organization_code': 'TEST001',
        'address': '测试地址',
        'contact_person': '测试联系人',
        'contact_phone': '13800138000',
        'data_security_officer': '张三',
        'personal_info_officer': '李四',
        'organization_type': '企业',
        'industry': '信息技术',
        'operating_region': '全国',
        'foreign_capital': 0,
        'assessment_start_date': datetime.now().strftime('%Y-%m-%d'),
        'assessment_end_date': datetime.now().strftime('%Y-%m-%d'),
        'assessment_scope': '测试范围',
        'created_by': 1,  # 假设admin用户ID为1
        'status': 'active'
    }
    
    try:
        cursor.execute('''
            INSERT INTO projects 
            (name, organization, organization_code, address, contact_person,
             contact_phone, data_security_officer, personal_info_officer,
             organization_type, industry, operating_region, foreign_capital,
             assessment_start_date, assessment_end_date, assessment_scope,
             created_by, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            project_data['name'],
            project_data['organization'],
            project_data['organization_code'],
            project_data['address'],
            project_data['contact_person'],
            project_data['contact_phone'],
            project_data['data_security_officer'],
            project_data['personal_info_officer'],
            project_data['organization_type'],
            project_data['industry'],
            project_data['operating_region'],
            project_data['foreign_capital'],
            project_data['assessment_start_date'],
            project_data['assessment_end_date'],
            project_data['assessment_scope'],
            project_data['created_by'],
            project_data['status']
        ))
        
        project_id = cursor.lastrowid
        conn.commit()
        
        print(f"成功创建测试项目，ID: {project_id}")
        
    except Exception as e:
        print(f"创建项目失败: {e}")
        conn.rollback()
    finally:
        conn.close()

if __name__ == "__main__":
    create_test_project()
