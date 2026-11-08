"""修复数据库连接检查逻辑"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# 读取interview_widget.py
with open('ui/interview_widget.py', 'r', encoding='utf-8') as f:
    content = f.read()

# 修复 _load_projects 方法
old_load_projects = '''    def _load_projects(self):
        """加载项目列表"""
        try:
            # 检查 db 是否为 None
            if self.db is None:
                print("[ERROR] 数据库连接未初始化")
                return

            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT id, name, organization FROM projects WHERE status != 'deleted'")
            projects = cursor.fetchall()
            conn.close()

            self.project_combo.clear()
            self.project_combo.addItem("-- 请选择项目 --", None)
            for project in projects:
                self.project_combo.addItem(
                    f"{project['name']} ({project['organization'] or '未填写'})",
                    project['id']
                )

            print(f"[OK] 加载了 {len(projects)} 个项目")

        except AttributeError as e:
            print(f"[ERROR] 数据库对象错误: {e}")
            if hasattr(self, 'window') and self.window():
                QMessageBox.warning(self, "错误", f"数据库对象错误: {e}")
        except Exception as e:
            print(f"[ERROR] 加载项目列表失败: {e}")
            if hasattr(self, 'window') and self.window():
                QMessageBox.warning(self, "错误", f"加载项目列表失败: {e}")'''

new_load_projects = '''    def _load_projects(self):
        """加载项目列表"""
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT id, name, organization FROM projects WHERE status != 'deleted'")
            projects = cursor.fetchall()
            conn.close()

            self.project_combo.clear()
            self.project_combo.addItem("-- 请选择项目 --", None)
            for project in projects:
                self.project_combo.addItem(
                    f"{project['name']} ({project['organization'] or '未填写'})",
                    project['id']
                )

            print(f"[OK] 加载了 {len(projects)} 个项目")

        except AttributeError as e:
            print(f"[ERROR] 数据库对象错误: {e}")
            if hasattr(self, 'window') and self.window():
                QMessageBox.warning(self, "错误", f"数据库对象错误: {e}")
        except Exception as e:
            print(f"[ERROR] 加载项目列表失败: {e}")
            if hasattr(self, 'window') and self.window():
                QMessageBox.warning(self, "错误", f"加载项目列表失败: {e}")'''

# 修复 _load_major_categories 方法
old_load_categories = '''    def _load_major_categories(self):
        """加载评估大项列表"""
        try:
            # 检查 db 是否为 None
            if self.db is None:
                print("[ERROR] 数据库连接未初始化")
                return

            items = self.db.get_interview_items()
            if not items:
                print("[WARNING] 数据库中暂无访谈项数据,请先导入访谈项")
                return

            categories = sorted(set(item['major_category'] for item in items if item.get('major_category')))

            self.major_category_combo.clear()
            self.major_category_combo.addItem("-- 全部大项 --", None)
            for category in categories:
                self.major_category_combo.addItem(category, category)

            print(f"[OK] 加载了 {len(categories)} 个评估大项")

        except AttributeError as e:
            print(f"[ERROR] 数据库对象错误: {e}")
            if hasattr(self, 'window') and self.window():
                QMessageBox.warning(self, "错误", f"数据库对象错误: {e}")
        except Exception as e:
            print(f"[ERROR] 加载评估大项失败: {e}")
            if hasattr(self, 'window') and self.window():
                QMessageBox.warning(self, "错误", f"加载评估大项失败: {e}")'''

new_load_categories = '''    def _load_major_categories(self):
        """加载评估大项列表"""
        try:
            items = self.db.get_interview_items()
            if not items:
                print("[WARNING] 数据库中暂无访谈项数据,请先导入访谈项")
                return

            categories = sorted(set(item['major_category'] for item in items if item.get('major_category')))

            self.major_category_combo.clear()
            self.major_category_combo.addItem("-- 全部大项 --", None)
            for category in categories:
                self.major_category_combo.addItem(category, category)

            print(f"[OK] 加载了 {len(categories)} 个评估大项")

        except AttributeError as e:
            print(f"[ERROR] 数据库对象错误: {e}")
            if hasattr(self, 'window') and self.window():
                QMessageBox.warning(self, "错误", f"数据库对象错误: {e}")
        except Exception as e:
            print(f"[ERROR] 加载评估大项失败: {e}")
            if hasattr(self, 'window') and self.window():
                QMessageBox.warning(self, "错误", f"加载评估大项失败: {e}")'''

# 执行替换
content = content.replace(old_load_projects, new_load_projects)
content = content.replace(old_load_categories, new_load_categories)

# 写回文件
with open('ui/interview_widget.py', 'w', encoding='utf-8') as f:
    f.write(content)

print("✓ 修复完成!")
print("  - 移除了错误的 'self.db is None' 检查")
print("  - self.db 是 DatabaseManager 对象,始终有效")
print("  - 保留了异常处理逻辑")
