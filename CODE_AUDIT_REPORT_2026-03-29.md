# DSRAv2.0 代码审计报告

**审计日期：** 2026-03-29  
**审计路径：** D:\Thinkpad\Desktop\新的\DSRAv2.0\WorkBuddy\dsra_software  
**文件总数：** 19 个 Python 源文件  
**编译状态：** ✅ 所有文件编译通过

---

## ✅ 代码质量总体评价

新版代码整体质量良好，已修复了旧版中的大部分问题：
- 登录流程已是原子事务 ✅
- 优先级选择有校验 ✅
- 文件上传前有预检查 ✅
- 报告章节编号大部分正确 ✅

---

## 🔴 发现并修复的问题

### 1. `report_generation_widget.py` — HTML 报告章节编号错误

**问题：** 第 8 节中子节编号混乱（8.1/8.2 出现多次，内容重复）

**修复：**
- 将重复的 "8.1 风险总体情况" 改为 "8.4 风险总体情况"
- 删除重复的 "8.2 风险处置建议" 部分

---

### 2. `report_generation_widget.py` — Word 导出章节编号重复

**问题：** Word 导出中有两个"四"章节（"四、业务系统情况" 和 "四、网络数据安全风险识别"）

**修复：**
- 将 "四、网络数据安全风险识别" 改为 "九、网络数据安全风险识别"
- 后续章节编号顺延

---

### 3. `risk_analysis_widget.py` — 风险得分计算逻辑不一致

**问题：** `_calculate_risk_score()` 使用 `(hazard + likelihood) / 2 * 20`，而 `_update_risk_level()` 使用 `hazard * likelihood`，两种方法结果完全不同

**修复：** 统一使用 `hazard * likelihood` 乘积法计算得分

---

### 4. `risk_analysis_widget.py` — `_batch_analyze()` 逻辑错误

**问题：** 批量分析时，所有行都使用相同的 spinbox 当前值，而不是逐行独立计算

**修复：** 改为从表格中逐行读取已有的危害程度和可能性值进行计算

---

## 🟡 建议改进项（非本次修复）

| # | 文件 | 建议 |
|---|------|------|
| 1 | `interview_item_widget.py` | `_load_evidence()` 在 `_init_ui()` 中被注释掉，已上传的证据材料首次加载时不显示，建议恢复或实现延迟加载 |
| 2 | `report_generation_widget.py` | HTML 和 Word 报告结构不一致（HTML 有 5 安全事件，Word 从四开始），建议统一模板 |
| 3 | `database.py` | 多处手动 `_get_connection()/conn.close()`，建议使用上下文管理器 |
| 4 | 全局 | 风险等级阈值从数据库配置读取，但 `risk_analysis_widget.py` 中硬编码了阈值逻辑 |

---

## ✅ 修复汇总

| # | 文件 | 问题 | 状态 |
|---|------|------|------|
| 1 | report_generation_widget.py | HTML 报告第 8 节子节编号重复 | ✅ 已修复 |
| 2 | report_generation_widget.py | Word 导出章节编号重复 | ✅ 已修复 |
| 3 | risk_analysis_widget.py | 风险得分计算逻辑不一致 | ✅ 已修复 |
| 4 | risk_analysis_widget.py | 批量分析逻辑错误 | ✅ 已修复 |

---

*审计完成，所有修改后文件编译检查通过。*
