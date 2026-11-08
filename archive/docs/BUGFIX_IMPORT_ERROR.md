# 导入错误修复总结

## 问题描述

运行软件时报错：
```
ImportError: cannot import name 'database' from 'utils' (C:\WorkBuddy\dsra_software\utils.py)
```

## 原因

`ui/risk_analysis_widget.py` 文件中错误地从 `utils` 模块导入了 `database`，但 `database` 是一个独立的模块，不在 `utils.py` 中。

## 修复方案

### 修复文件
`ui/risk_analysis_widget.py`

### 修复代码

**修复前（第15行）**:
```python
from utils import ChartUtil, ReportUtil, database
```

**修复后（第15-16行）**:
```python
from utils import ChartUtil, ReportUtil
from database import DatabaseManager
```

## 修复状态

✅ **已修复** - 导入错误已解决

## 后续步骤

用户运行程序前需要先安装依赖包：

### 方法1: 使用pip安装
```bash
cd C:/WorkBuddy/dsra_software
pip install -r requirements.txt
```

### 方法2: 运行安装脚本
```bash
cd C:/WorkBuddy/dsra_software
.\install_dependencies.ps1
```

### 方法3: 双击run.bat
直接双击 `run.bat` 文件，脚本会自动检查并安装依赖。

## 新增文档

1. **TROUBLESHOOTING.md** - 详细的故障排查指南
   - 包含常见问题及解决方案
   - 提供诊断命令
   - 预防措施建议

2. **install_dependencies.ps1** - 依赖包安装脚本
   - 自动检查Python版本
   - 自动安装所有依赖包
   - 显示安装进度和结果

## 测试验证

修复后，程序应该可以正常启动。如果仍然遇到问题，请参考 TROUBLESHOOTING.md 文档。

---

**修复时间**: 2026-03-21
**修复人**: WorkBuddy AI Assistant
