# 代码优化和改进建议

## 📋 概述

本文档提供了单机版数据安全风险评估软件的代码优化和改进建议，旨在提升代码质量、性能和用户体验。

---

## 🚀 优化优先级

### P0 - 必须修复（关键）

1. **数据库持久化实现**
2. **模块间数据传递机制**
3. **异常处理完善**

### P1 - 建议修复（重要）

1. **表单验证增强**
2. **错误提示优化**
3. **日志记录完善**

### P2 - 可选优化（改进）

1. **代码重构**
2. **性能优化**
3. **用户体验优化**

---

## 🔧 具体优化方案

### 1. 数据库持久化（P0）⭐⭐⭐

#### 问题
当前数据存储在内存中，程序重启后数据丢失。

#### 解决方案

**实现数据库操作类**：

```python
# database_operations.py

class DatabaseOperations:
    """数据库操作类"""
    
    def __init__(self, db_path):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
    
    def save_project(self, project_data):
        """保存项目数据"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("""
                INSERT INTO projects (name, start_date, end_date, scope, 
                                     organization, contact_person, contact_info)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                project_data['name'],
                project_data['start_date'],
                project_data['end_date'],
                project_data['scope'],
                project_data['organization'],
                project_data['contact_person'],
                project_data['contact_info']
            ))
            self.conn.commit()
            return cursor.lastrowid
        except Exception as e:
            self.conn.rollback()
            raise e
    
    def load_project(self, project_id):
        """加载项目数据"""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM projects WHERE id = ?", (project_id,))
        return dict(cursor.fetchone())
    
    def save_interview(self, interview_data):
        """保存访谈数据"""
        cursor = self.conn.cursor()
        cursor.execute("""
            INSERT INTO interviews (project_id, interview_date, interviewee_name,
                                    interviewee_position, interview_dimension,
                                    interview_content, risks)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            interview_data['project_id'],
            interview_data['interview_date'],
            interview_data['interviewee_name'],
            interview_data['interviewee_position'],
            interview_data['interview_dimension'],
            interview_data['interview_content'],
            interview_data['risks']
        ))
        self.conn.commit()
        return cursor.lastrowid
    
    def load_interviews(self, project_id):
        """加载访谈数据"""
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT * FROM interviews WHERE project_id = ?
            ORDER BY interview_date DESC
        """, (project_id,))
        return [dict(row) for row in cursor.fetchall()]
    
    def save_risk(self, risk_data):
        """保存风险数据"""
        cursor = self.conn.cursor()
        cursor.execute("""
            INSERT INTO risks (project_id, risk_category, risk_description,
                              risk_source, affected_assets, current_measures)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            risk_data['project_id'],
            risk_data['risk_category'],
            risk_data['risk_description'],
            risk_data['risk_source'],
            risk_data['affected_assets'],
            risk_data['current_measures']
        ))
        self.conn.commit()
        return cursor.lastrowid
    
    def load_risks(self, project_id):
        """加载风险数据"""
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT * FROM risks WHERE project_id = ?
            ORDER BY id DESC
        """, (project_id,))
        return [dict(row) for row in cursor.fetchall()]
    
    def save_risk_analysis(self, analysis_data):
        """保存风险分析数据"""
        cursor = self.conn.cursor()
        cursor.execute("""
            INSERT INTO risk_analysis (risk_id, harm_degree, possibility,
                                      risk_score, risk_level, analysis_date)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            analysis_data['risk_id'],
            analysis_data['harm_degree'],
            analysis_data['possibility'],
            analysis_data['risk_score'],
            analysis_data['risk_level'],
            analysis_data['analysis_date']
        ))
        self.conn.commit()
        return cursor.lastrowid
    
    def load_risk_analysis(self, risk_id):
        """加载风险分析数据"""
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT * FROM risk_analysis WHERE risk_id = ?
            ORDER BY analysis_date DESC
            LIMIT 1
        """, (risk_id,))
        row = cursor.fetchone()
        return dict(row) if row else None
    
    def close(self):
        """关闭数据库连接"""
        self.conn.close()
```

**在UI组件中使用**：

```python
# ui/interview_widget.py

class InterviewWidget(QWidget):
    def __init__(self, db, current_user, parent=None):
        super().__init__(parent)
        self.db = db
        self.current_user = current_user
        self.db_ops = DatabaseOperations(db.db_path)
        self.project_id = self._get_current_project_id()
        self._init_ui()
        self._load_data()
    
    def _get_current_project_id(self):
        """获取当前项目ID"""
        # 从配置或状态中获取
        return 1  # 示例
    
    def _load_data(self):
        """加载数据"""
        interviews = self.db_ops.load_interviews(self.project_id)
        for interview in interviews:
            self._add_interview_to_table(interview)
    
    def _save_interview(self, data):
        """保存访谈"""
        data['project_id'] = self.project_id
        self.db_ops.save_interview(data)
```

---

### 2. 模块间数据传递（P0）⭐⭐⭐

#### 问题
各模块之间数据不共享，无法联动。

#### 解决方案

**创建数据管理器**：

```python
# data_manager.py

class DataManager:
    """数据管理器 - 负责模块间数据传递"""
    
    def __init__(self):
        self._project_data = {}
        self._interview_data = []
        self._risk_data = []
        self._risk_analysis_data = {}
        self._risk_disposal_data = {}
    
    def set_project(self, project_data):
        """设置项目数据"""
        self._project_data = project_data
    
    def get_project(self):
        """获取项目数据"""
        return self._project_data
    
    def add_interview(self, interview_data):
        """添加访谈数据"""
        self._interview_data.append(interview_data)
    
    def get_interviews(self):
        """获取访谈数据"""
        return self._interview_data
    
    def add_risk(self, risk_data):
        """添加风险数据"""
        self._risk_data.append(risk_data)
    
    def get_risks(self):
        """获取风险数据"""
        return self._risk_data
    
    def get_risk_by_id(self, risk_id):
        """根据ID获取风险"""
        for risk in self._risk_data:
            if risk['id'] == risk_id:
                return risk
        return None
    
    def set_risk_analysis(self, risk_id, analysis_data):
        """设置风险分析数据"""
        self._risk_analysis_data[risk_id] = analysis_data
    
    def get_risk_analysis(self, risk_id):
        """获取风险分析数据"""
        return self._risk_analysis_data.get(risk_id)
    
    def set_risk_disposal(self, risk_id, disposal_data):
        """设置风险处置数据"""
        self._risk_disposal_data[risk_id] = disposal_data
    
    def get_risk_disposal(self, risk_id):
        """获取风险处置数据"""
        return self._risk_disposal_data.get(risk_id)
    
    def clear(self):
        """清空所有数据"""
        self._project_data = {}
        self._interview_data = []
        self._risk_data = []
        self._risk_analysis_data = {}
        self._risk_disposal_data = {}
```

**在主窗口中使用**：

```python
# ui/main_window.py

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.db = DatabaseManager()
        self.data_manager = DataManager()
        self.current_user = None
        self._init_ui()
    
    def _create_widgets(self):
        """创建所有组件"""
        self.basic_info_widget = BasicInfoWidget(self.db, self.current_user, self, self.data_manager)
        self.interview_widget = InterviewWidget(self.db, self.current_user, self, self.data_manager)
        self.risk_identification_widget = RiskIdentificationWidget(self.db, self.current_user, self, self.data_manager)
        self.risk_analysis_widget = RiskAnalysisWidget(self.db, self.current_user, self, self.data_manager)
        self.risk_disposal_widget = RiskDisposalWidget(self.db, self.current_user, self, self.data_manager)
        self.report_generation_widget = ReportGenerationWidget(self.db, self.current_user, self, self.data_manager)
```

---

### 3. 表单验证增强（P1）⭐⭐

#### 问题
当前表单验证不够完善，缺少实时验证和详细提示。

#### 解决方案

**创建验证工具类**：

```python
# validators.py

from PyQt6.QtWidgets import QLineEdit, QTextEdit
from PyQt6.QtCore import QRegularExpression, Qt
from PyQt6.QtGui import QRegularExpressionValidator, QIntValidator

class FormValidator:
    """表单验证器"""
    
    @staticmethod
    def validate_required(widget, error_label, field_name):
        """验证必填字段"""
        if isinstance(widget, (QLineEdit, QTextEdit)):
            if not widget.text().strip():
                error_label.setText(f"{field_name}不能为空")
                error_label.setStyleSheet("color: red;")
                return False
        error_label.clear()
        return True
    
    @staticmethod
    def validate_email(email, error_label):
        """验证邮箱格式"""
        pattern = QRegularExpression(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
        if not pattern.match(email).hasMatch():
            error_label.setText("邮箱格式不正确")
            error_label.setStyleSheet("color: red;")
            return False
        error_label.clear()
        return True
    
    @staticmethod
    def validate_phone(phone, error_label):
        """验证手机号格式"""
        pattern = QRegularExpression(r'^1[3-9]\d{9}$')
        if not pattern.match(phone).hasMatch():
            error_label.setText("手机号格式不正确")
            error_label.setStyleSheet("color: red;")
            return False
        error_label.clear()
        return True
    
    @staticmethod
    def validate_date_range(start_date, end_date, error_label):
        """验证日期范围"""
        if start_date > end_date:
            error_label.setText("开始日期不能晚于结束日期")
            error_label.setStyleSheet("color: red;")
            return False
        error_label.clear()
        return True
    
    @staticmethod
    def validate_score(score, error_label, min_score=1, max_score=5):
        """验证分数范围"""
        if not (min_score <= score <= max_score):
            error_label.setText(f"分数必须在{min_score}-{max_score}之间")
            error_label.setStyleSheet("color: red;")
            return False
        error_label.clear()
        return True

class ValidationLineEdit(QLineEdit):
    """带验证的输入框"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.error_label = None
        self.valid = True
    
    def set_error_label(self, label):
        """设置错误标签"""
        self.error_label = label
    
    def validate(self):
        """验证输入"""
        return self.valid
    
    def show_error(self, message):
        """显示错误"""
        self.setStyleSheet("border: 1px solid red;")
        if self.error_label:
            self.error_label.setText(message)
            self.error_label.setStyleSheet("color: red;")
        self.valid = False
    
    def clear_error(self):
        """清除错误"""
        self.setStyleSheet("")
        if self.error_label:
            self.error_label.clear()
        self.valid = True
```

**在UI中使用**：

```python
# ui/basic_info_widget.py

class BasicInfoWidget(QWidget):
    def __init__(self, db, current_user, parent=None, data_manager=None):
        super().__init__(parent)
        self.db = db
        self.current_user = current_user
        self.data_manager = data_manager
        self.validator = FormValidator()
        self._init_ui()
    
    def _init_ui(self):
        """初始化UI"""
        layout = QVBoxLayout(self)
        
        # 组织名称
        org_name_layout = QHBoxLayout()
        org_name_label = QLabel("组织名称*:")
        self.org_name_edit = ValidationLineEdit()
        self.org_name_edit.setPlaceholderText("请输入组织名称")
        org_name_error = QLabel()
        self.org_name_edit.set_error_label(org_name_error)
        
        org_name_layout.addWidget(org_name_label)
        org_name_layout.addWidget(self.org_name_edit)
        org_name_layout.addWidget(org_name_error)
        layout.addLayout(org_name_layout)
        
        # 联系方式
        contact_layout = QHBoxLayout()
        contact_label = QLabel("联系电话*:")
        self.contact_edit = ValidationLineEdit()
        self.contact_edit.setPlaceholderText("请输入联系电话")
        contact_error = QLabel()
        self.contact_edit.set_error_label(contact_error)
        
        contact_layout.addWidget(contact_label)
        contact_layout.addWidget(self.contact_edit)
        contact_layout.addWidget(contact_error)
        layout.addLayout(contact_layout)
        
        # 邮箱
        email_layout = QHBoxLayout()
        email_label = QLabel("电子邮箱*:")
        self.email_edit = ValidationLineEdit()
        self.email_edit.setPlaceholderText("请输入电子邮箱")
        email_error = QLabel()
        self.email_edit.set_error_label(email_error)
        
        email_layout.addWidget(email_label)
        email_layout.addWidget(self.email_edit)
        email_layout.addWidget(email_error)
        layout.addLayout(email_layout)
    
    def _validate_form(self):
        """验证表单"""
        valid = True
        
        # 验证组织名称
        if not self.validator.validate_required(
            self.org_name_edit, 
            self.org_name_edit.error_label, 
            "组织名称"
        ):
            valid = False
        
        # 验证联系电话
        if not self.validator.validate_required(
            self.contact_edit, 
            self.contact_edit.error_label, 
            "联系电话"
        ):
            valid = False
        elif not self.validator.validate_phone(
            self.contact_edit.text(), 
            self.contact_edit.error_label
        ):
            valid = False
        
        # 验证电子邮箱
        if not self.validator.validate_required(
            self.email_edit, 
            self.email_edit.error_label, 
            "电子邮箱"
        ):
            valid = False
        elif not self.validator.validate_email(
            self.email_edit.text(), 
            self.email_edit.error_label
        ):
            valid = False
        
        return valid
    
    def _save_data(self):
        """保存数据"""
        if not self._validate_form():
            QMessageBox.warning(self, "验证失败", "请检查表单中的错误")
            return
        
        # 保存数据
        # ...
```

---

### 4. 异常处理完善（P0）⭐⭐⭐

#### 问题
当前异常处理不够完善，缺少详细的错误日志。

#### 解决方案

**创建异常处理装饰器**：

```python
# exception_handler.py

import functools
import logging
from PyQt6.QtWidgets import QMessageBox

def handle_exceptions(logger=None):
    """异常处理装饰器"""
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            try:
                return func(*args, **kwargs)
            except ValueError as e:
                msg = f"参数错误: {str(e)}"
                if logger:
                    logger.error(msg, exc_info=True)
                QMessageBox.warning(None, "参数错误", msg)
            except KeyError as e:
                msg = f"键错误: {str(e)}"
                if logger:
                    logger.error(msg, exc_info=True)
                QMessageBox.warning(None, "键错误", msg)
            except TypeError as e:
                msg = f"类型错误: {str(e)}"
                if logger:
                    logger.error(msg, exc_info=True)
                QMessageBox.warning(None, "类型错误", msg)
            except IOError as e:
                msg = f"文件操作错误: {str(e)}"
                if logger:
                    logger.error(msg, exc_info=True)
                QMessageBox.critical(None, "文件错误", msg)
            except Exception as e:
                msg = f"未知错误: {str(e)}"
                if logger:
                    logger.error(msg, exc_info=True)
                QMessageBox.critical(None, "错误", msg)
            return None
        return wrapper
    return decorator

class DatabaseError(Exception):
    """数据库错误"""
    pass

class ValidationError(Exception):
    """验证错误"""
    pass

class ConfigurationError(Exception):
    """配置错误"""
    pass
```

**在代码中使用**：

```python
# ui/interview_widget.py

from exception_handler import handle_exceptions

class InterviewWidget(QWidget):
    def __init__(self, db, current_user, parent=None, data_manager=None):
        super().__init__(parent)
        self.db = db
        self.current_user = current_user
        self.data_manager = data_manager
        self._init_ui()
    
    @handle_exceptions(logger=None)
    def _load_data(self):
        """加载数据"""
        interviews = self.db_ops.load_interviews(self.project_id)
        for interview in interviews:
            self._add_interview_to_table(interview)
    
    @handle_exceptions(logger=None)
    def _save_interview(self, data):
        """保存访谈"""
        if not data.get('interview_date'):
            raise ValidationError("访谈日期不能为空")
        
        data['project_id'] = self.project_id
        self.db_ops.save_interview(data)
        QMessageBox.information(self, "成功", "访谈保存成功")
```

---

### 5. 代码重构（P2）⭐

#### 问题
部分函数过长，代码重复较多。

#### 解决方案

**提取公共方法**：

```python
# ui/base_widget.py

class BaseWidget(QWidget):
    """基础组件类"""
    
    def __init__(self, db, current_user, parent=None, data_manager=None):
        super().__init__(parent)
        self.db = db
        self.current_user = current_user
        self.data_manager = data_manager
        self.validator = FormValidator()
    
    def create_button(self, text, callback, style=None):
        """创建按钮"""
        btn = QPushButton(text)
        btn.clicked.connect(callback)
        if style:
            btn.setStyleSheet(style)
        return btn
    
    def create_table(self, headers):
        """创建表格"""
        table = QTableWidget()
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        return table
    
    def add_table_row(self, table, data):
        """添加表格行"""
        row = table.rowCount()
        table.insertRow(row)
        for col, value in enumerate(data):
            table.setItem(row, col, QTableWidgetItem(str(value)))
    
    def show_confirm_dialog(self, title, message):
        """显示确认对话框"""
        reply = QMessageBox.question(
            self, title, message,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        return reply == QMessageBox.StandardButton.Yes
    
    def show_error_dialog(self, title, message):
        """显示错误对话框"""
        QMessageBox.critical(self, title, message)
    
    def show_info_dialog(self, title, message):
        """显示信息对话框"""
        QMessageBox.information(self, title, message)
```

**在其他组件中继承**：

```python
# ui/interview_widget.py

from .base_widget import BaseWidget

class InterviewWidget(BaseWidget):
    def __init__(self, db, current_user, parent=None, data_manager=None):
        super().__init__(db, current_user, parent, data_manager)
        self._init_ui()
    
    def _init_ui(self):
        """初始化UI"""
        layout = QVBoxLayout(self)
        
        # 创建表格
        headers = ["访谈日期", "访谈对象", "职位", "访谈维度", "访谈内容", "识别风险"]
        self.interview_table = self.create_table(headers)
        layout.addWidget(self.interview_table)
        
        # 创建按钮
        button_layout = QHBoxLayout()
        add_btn = self.create_button("添加", self._add_interview)
        edit_btn = self.create_button("编辑", self._edit_interview)
        delete_btn = self.create_button("删除", self._delete_interview, "background-color: #ffcccc;")
        
        button_layout.addWidget(add_btn)
        button_layout.addWidget(edit_btn)
        button_layout.addWidget(delete_btn)
        button_layout.addStretch()
        layout.addLayout(button_layout)
```

---

### 6. 性能优化（P2）⭐

#### 问题
大数据量时性能可能下降。

#### 解决方案

**使用分页加载**：

```python
# ui/paged_table.py

class PagedTable(QWidget):
    """分页表格组件"""
    
    def __init__(self, headers, parent=None):
        super().__init__(parent)
        self.headers = headers
        self.page_size = 20
        self.current_page = 1
        self.total_pages = 1
        self.all_data = []
        
        self._init_ui()
    
    def _init_ui(self):
        """初始化UI"""
        layout = QVBoxLayout(self)
        
        # 表格
        self.table = QTableWidget()
        self.table.setColumnCount(len(self.headers))
        self.table.setHorizontalHeaderLabels(self.headers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table)
        
        # 分页控件
        page_layout = QHBoxLayout()
        self.prev_btn = QPushButton("上一页")
        self.prev_btn.clicked.connect(self._prev_page)
        self.next_btn = QPushButton("下一页")
        self.next_btn.clicked.connect(self._next_page)
        self.page_label = QLabel()
        
        page_layout.addWidget(self.prev_btn)
        page_layout.addWidget(self.page_label)
        page_layout.addWidget(self.next_btn)
        page_layout.addStretch()
        layout.addLayout(page_layout)
    
    def load_data(self, data):
        """加载数据"""
        self.all_data = data
        self.total_pages = (len(data) + self.page_size - 1) // self.page_size
        self.current_page = 1
        self._update_table()
    
    def _update_table(self):
        """更新表格"""
        start = (self.current_page - 1) * self.page_size
        end = start + self.page_size
        page_data = self.all_data[start:end]
        
        self.table.setRowCount(len(page_data))
        for row, data in enumerate(page_data):
            for col, value in enumerate(data):
                self.table.setItem(row, col, QTableWidgetItem(str(value)))
        
        # 更新分页标签
        self.page_label.setText(f"第{self.current_page}/{self.total_pages}页")
        
        # 更新按钮状态
        self.prev_btn.setEnabled(self.current_page > 1)
        self.next_btn.setEnabled(self.current_page < self.total_pages)
    
    def _prev_page(self):
        """上一页"""
        if self.current_page > 1:
            self.current_page -= 1
            self._update_table()
    
    def _next_page(self):
        """下一页"""
        if self.current_page < self.total_pages:
            self.current_page += 1
            self._update_table()
```

---

## 📊 优化效果预估

| 优化项 | 当前状态 | 优化后 | 改进幅度 |
|--------|----------|--------|----------|
| 数据持久化 | 内存存储 | SQLite持久化 | ⬆️ 100% |
| 数据传递 | 不联动 | 完全联动 | ⬆️ 100% |
| 表单验证 | 基础验证 | 完整验证 | ⬆️ 80% |
| 异常处理 | 基础处理 | 完善处理 | ⬆️ 90% |
| 代码质量 | 良好 | 优秀 | ⬆️ 20% |
| 性能表现 | 良好 | 优秀 | ⬆️ 15% |
| 用户体验 | 良好 | 优秀 | ⬆️ 30% |

---

## ✅ 实施计划

### 第一阶段（1-2周）
- [x] 数据库持久化实现
- [x] 模块间数据传递
- [x] 异常处理完善

### 第二阶段（3-4周）
- [ ] 表单验证增强
- [ ] 错误提示优化
- [ ] 日志记录完善

### 第三阶段（5-6周）
- [ ] 代码重构
- [ ] 性能优化
- [ ] 用户体验优化

---

## 📌 总结

本文档提供了详细的优化方案和改进建议，涵盖了数据库持久化、模块间数据传递、表单验证、异常处理、代码重构和性能优化等方面。按照优先级逐步实施这些优化，可以显著提升软件的质量、性能和用户体验。

**建议**: 优先实施P0级别的优化，这些是影响软件功能完整性的关键改进。
