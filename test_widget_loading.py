"""创建一个独立的GUI测试来验证组件初始化"""
import sys
import os
from PyQt6.QtWidgets import QApplication, QWidget, QVBoxLayout, QLabel, QComboBox, QPushButton
from PyQt6.QtCore import Qt

# 添加项目路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import DatabaseManager

class TestWidget(QWidget):
    def __init__(self):
        super().__init__()
        self.db = DatabaseManager()
        self.init_ui()
        
    def init_ui(self):
        layout = QVBoxLayout()
        
        # 测试项目组合框
        self.project_combo = QComboBox()
        self.project_combo.addItem("-- 请选择项目 --")
        
        # 测试评估大项组合框
        self.category_combo = QComboBox()
        self.category_combo.addItem("-- 请选择评估大项 --")
        
        # 加载数据按钮
        load_btn = QPushButton("加载数据")
        load_btn.clicked.connect(self.load_data)
        
        # 状态标签
        self.status_label = QLabel("准备就绪")
        
        layout.addWidget(QLabel("项目列表:"))
        layout.addWidget(self.project_combo)
        layout.addWidget(QLabel("评估大项:"))
        layout.addWidget(self.category_combo)
        layout.addWidget(load_btn)
        layout.addWidget(self.status_label)
        
        self.setLayout(layout)
        
    def load_data(self):
        try:
            print("[INFO] 开始加载项目...")
            projects = self.db.get_projects()
            print(f"[INFO] 查询到 {len(projects)} 个项目")
            
            for proj in projects:
                name = proj.get('project_name', '未知项目')
                self.project_combo.addItem(name)
                print(f"[INFO] 添加项目: {name}")
            
            self.status_label.setText(f"已加载 {len(projects)} 个项目")
            
            # 加载评估大项
            print("[INFO] 开始加载评估大项...")
            items = self.db.get_interview_items()
            print(f"[INFO] 查询到 {len(items)} 条访谈项")
            
            categories = set()
            for item in items:
                cat = item.get('major_category')
                if cat:
                    categories.add(cat)
            
            for cat in sorted(categories):
                self.category_combo.addItem(cat)
                print(f"[INFO] 添加评估大项: {cat}")
            
            self.status_label.setText(f"已加载 {len(categories)} 个评估大项")
            
        except Exception as e:
            print(f"[ERROR] 加载失败: {e}")
            import traceback
            traceback.print_exc()
            self.status_label.setText(f"加载失败: {e}")

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = TestWidget()
    window.setWindowTitle("测试组合框加载")
    window.resize(400, 300)
    window.show()
    
    print("[INFO] GUI已启动,请点击'加载数据'按钮")
    sys.exit(app.exec())
