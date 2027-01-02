# 软件故障排查指南

> ⚠️ **本文为 Python 遗留版排障文档（其源码已于 2027-01-02 删除，如需查阅可回溯提交 `22974ef` 前后的历史）。**
> 当前 Go 版问题排查：见 `QUICKSTART.md` 的“问题排查”一节，或 `dsra-go/docs/使用手册_Go版.md`；下文仅适用于历史版本维护。

## 📋 常见问题及解决方案

---

## 1. ImportError 错误

### 问题描述
```
ImportError: cannot import name 'database' from 'utils'
```

### 原因
`risk_analysis_widget.py` 文件中错误地从 `utils` 模块导入了 `database`，但 `database` 是一个独立的模块。

### 解决方案 ✅ 已修复
**修复文件**: `ui/risk_analysis_widget.py`

**修复前**:
```python
from utils import ChartUtil, ReportUtil, database
```

**修复后**:
```python
from utils import ChartUtil, ReportUtil
from database import DatabaseManager
```

**状态**: ✅ 已修复

---

## 2. ModuleNotFoundError: No module named 'PyQt6'

### 问题描述
```
ModuleNotFoundError: No module named 'PyQt6'
```

### 原因
缺少必要的Python依赖包。

### 解决方案

#### 方法1: 使用pip安装（推荐）

```bash
# 进入项目目录
cd C:/WorkBuddy/dsra_software

# 安装所有依赖
pip install -r requirements.txt
```

#### 方法2: 逐个安装

```bash
pip install PyQt6>=6.5.0
pip install pycryptodome>=3.18.0
pip install reportlab>=3.6.12
pip install matplotlib>=3.7.0
pip install python-docx>=0.8.11
pip install openpyxl>=3.1.0
pip install pillow>=10.0.0
```

#### 方法3: 使用run.bat脚本

直接双击 `run.bat` 文件，脚本会自动检查并安装依赖。

---

## 3. Python版本不兼容

### 问题描述
程序启动失败或出现语法错误。

### 原因
Python版本过低，不支持某些Python特性。

### 解决方案

**要求**: Python 3.7 或更高版本

**检查Python版本**:
```bash
python --version
```

**如果版本低于3.7**:
1. 从 https://www.python.org/downloads/ 下载最新版本的Python
2. 安装时勾选 "Add Python to PATH"
3. 重新安装依赖包

---

## 4. 数据库文件不存在

### 问题描述
```
sqlite3.OperationalError: no such table: xxx
```

### 原因
数据库文件未创建或表结构未初始化。

### 解决方案

**自动创建**: 程序首次运行时会自动创建数据库文件和表结构。

**手动初始化**:
```python
# 运行以下Python代码
from database import DatabaseManager

db = DatabaseManager()
db.init_database()  # 初始化数据库
print("数据库初始化完成")
```

---

## 5. 登录失败

### 问题描述
无法登录系统。

### 可能原因

### 原因1: 用户名或密码错误

**默认账号**:
- 用户名: `admin`
- 密码: `admin123`

### 原因2: 数据库中无用户记录

**解决方法**: 重新初始化数据库
```python
from database import DatabaseManager
from utils import PasswordUtil

db = DatabaseManager()
db.init_database()

# 创建默认用户
password_hash = PasswordUtil.hash_password("admin123")
db.cursor.execute(
    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
    ("admin", password_hash, "admin", "2026-03-21")
)
db.conn.commit()
print("默认用户已创建")
```

---

## 6. 界面显示异常

### 问题描述
界面显示不正常或崩溃。

### 可能原因及解决方案

### 原因1: PyQt6版本不兼容

**解决方法**: 更新PyQt6到最新版本
```bash
pip install --upgrade PyQt6
```

### 原因2: 系统DPI设置问题

**解决方法**: 在 `main.py` 中添加DPI缩放支持
```python
import sys
from PyQt6.QtWidgets import QApplication
from PyQt6.QtCore import Qt

# 启用高DPI支持
if hasattr(Qt, 'AA_EnableHighDpiScaling'):
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
if hasattr(Qt, 'AA_UseHighDpiPixmaps'):
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
```

---

## 7. 报告生成失败

### 问题描述
无法生成或导出报告。

### 可能原因及解决方案

### 原因1: 缺少依赖包

**解决方法**: 安装依赖包
```bash
pip install python-docx
pip install reportlab
```

### 原因2: 数据为空

**解决方法**: 确保至少完成以下操作:
- 基础信息配置
- 至少一个访谈记录
- 至少一个风险项
- 至少一个风险分析

---

## 8. 图表显示失败

### 问题描述
统计图表无法显示。

### 可能原因及解决方案

### 原因1: 缺少matplotlib或pillow

**解决方法**: 安装依赖包
```bash
pip install matplotlib
pip install pillow
```

### 原因2: 数据为空

**解决方法**: 确保已完成风险分析，有可用的数据

---

## 9. 文件保存失败

### 问题描述
无法保存或导出文件。

### 可能原因及解决方案

### 原因1: 文件路径不存在

**解决方法**: 确保保存路径存在且有写入权限

### 原因2: 文件被占用

**解决方法**: 关闭已打开的同名文件后重试

### 原因3: 磁盘空间不足

**解决方法**: 清理磁盘空间后重试

---

## 10. 性能问题

### 问题描述
程序运行缓慢或卡顿。

### 可能原因及解决方案

### 原因1: 数据量过大

**解决方法**:
- 使用分页加载
- 定期清理历史数据
- 优化数据库查询

### 原因2: 内存不足

**解决方法**:
- 关闭其他程序释放内存
- 增加系统内存
- 使用64位Python

---

## 📞 获取帮助

### 1. 查看日志

程序运行时会记录操作日志，可以通过系统管理模块的"日志审计"功能查看。

### 2. 检查文档

参考以下文档获取帮助:
- README.md - 项目说明
- QUICKSTART.md - 快速入门
- MODULE_TEST.md - 模块测试说明
- TEST_OPTIMIZATION_REPORT.md - 测试报告

### 3. 联系支持

如果问题仍未解决，请提供以下信息:
- 错误信息截图
- 操作步骤
- 系统环境信息（Python版本、操作系统等）
- 日志文件内容

---

## 🔧 诊断命令

### 检查Python版本
```bash
python --version
```

### 检查已安装的包
```bash
pip list
```

### 检查依赖包
```bash
pip check
```

### 检查语法错误
```bash
python -m py_compile main.py
python -m py_compile ui/*.py
```

### 测试数据库连接
```python
from database import DatabaseManager

db = DatabaseManager()
print(f"数据库路径: {db.db_path}")
print(f"数据库文件存在: {db.db_exists()}")
```

---

## 📌 预防措施

### 1. 定期备份数据

建议定期备份:
- 数据库文件 (`dsra.db`)
- 配置文件 (如有)
- 重要文档

### 2. 保持软件更新

定期更新依赖包:
```bash
pip install --upgrade -r requirements.txt
```

### 3. 使用正确的Python环境

确保使用Python 3.7+版本，建议使用虚拟环境:
```bash
# 创建虚拟环境
python -m venv venv

# 激活虚拟环境（Windows）
venv\Scripts\activate

# 安装依赖
pip install -r requirements.txt
```

---

## ✅ 问题修复记录

| 日期 | 问题描述 | 修复方案 | 状态 |
|------|----------|----------|------|
| 2026-03-21 | ImportError: cannot import 'database' from 'utils' | 修正导入语句 | ✅ 已修复 |

---

*文档更新时间: 2026-03-21*
*文档维护人: WorkBuddy AI Assistant*
