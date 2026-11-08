from database import DatabaseManager
from ui.interview_widget import InterviewWidget
from models import User
from PyQt6.QtWidgets import QApplication
import sys

def test_interview_assessment():
    """测试访谈评估功能"""
    print("测试访谈评估功能...")
    
    # 创建数据库管理器
    db = DatabaseManager()
    
    # 创建测试用户
    test_user = User(id=1, username='test', password_hash='test', role='admin')
    
    # 创建应用实例
    app = QApplication(sys.argv)
    
    # 创建访谈评估组件
    widget = InterviewWidget(db, test_user)
    
    # 测试项目列表加载
    print("\n测试项目列表加载:")
    widget._load_projects()
    project_count = widget.project_combo.count()
    print(f"项目数量: {project_count}")
    for i in range(project_count):
        print(f"  {i}: {widget.project_combo.itemText(i)}")
    
    # 测试评估大项加载
    print("\n测试评估大项加载:")
    widget._load_major_categories()
    category_count = widget.major_category_combo.count()
    print(f"评估大项数量: {category_count}")
    for i in range(category_count):
        print(f"  {i}: {widget.major_category_combo.itemText(i)}")
    
    # 模拟选择项目
    if project_count > 1:
        widget.project_combo.setCurrentIndex(1)
        print(f"\n已选择项目: {widget.project_combo.currentText()}")
        print(f"项目ID: {widget.project_combo.currentData()}")
    
    # 模拟选择评估大项
    if category_count > 1:
        widget.major_category_combo.setCurrentIndex(1)
        print(f"\n已选择评估大项: {widget.major_category_combo.currentText()}")
    
    print("\n测试完成！")

if __name__ == "__main__":
    test_interview_assessment()
