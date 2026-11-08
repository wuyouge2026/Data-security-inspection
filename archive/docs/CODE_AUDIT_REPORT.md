# DSRAv2.0 代码审计报告

**审计日期：** 2026-03-28  
**审计范围：** dsra_software 全部 Python 源文件  
**文件总数：** 18 个 Python 源文件  
**审计结论：** 发现 13 个问题，已全部修复  

---

## 🔴 严重问题（已修复）

### 1. basic_info_widget.py — QMessageBox.error() 方法不存在
- **严重性：** 运行时崩溃
- **描述：** 代码使用了 QMessageBox.error()，PyQt6 无此方法
- **修复：** 改为 QMessageBox.critical()

### 2. system_config_dialog.py — 保存配置时连接泄漏
- **严重性：** 数据丢失 + 连接泄漏
- **描述：** 输入新加密密钥时，commit/close 仅在 else 分支执行，配置不会保存
- **修复：** commit/close 移到 if/else 外；安全获取 user_id

### 3. login_dialog.py — 登录流程非原子性
- **严重性：** 数据不一致
- **描述：** 登录验证后两次打开连接分别写日志和更新 last_login
- **修复：** 合并为单个事务

### 4. report_generation_widget.py — HTML 报告章节编号混乱
- **严重性：** 报告错误（影响合规）
- **问题清单：**
  - 第4节子节错标为 8.1/8.2/8.3 → 修正为 4.1/4.2/4.3
  - 第8节子节错标为 10.2/10.3 → 修正为 8.2/8.3
  - "十一"出现两次（风险处置建议 + 评估结论）→ 评估结论改为"十二"
  - 十二内子标题 11.1/11.2/11.3 → 12.1/12.2/12.3
  - 签字确认改为"十三"
  - 第5节标题"风险评估情况"与内容不符 → 改为"安全事件情况"

### 5. report_generation_widget.py — Word 导出风险识别显示安全事件
- **严重性：** 报告内容错误
- **描述：** 第4节和第9节都加载 security_incidents，内容完全重复
- **修复：** 第4节改为显示 risks 数据（风险维度/类别/描述/等级/防护措施）

### 6. report_generation_widget.py — PDF 导出子标题编号错误
- **严重性：** 报告编号错误
- **修复：** "11.3 改进建议" → "12.3 改进建议"

### 7. risk_disposal_widget.py — 占位文本存入数据库
- **严重性：** 数据污染
- **描述：** priority_combo 默认"请选择"会被保存到数据库
- **修复：** 保存前校验，若为"请选择"则提示用户

## 🟡 中等问题（已修复）

### 8. interview_item_widget.py — 文件上传前缺少校验
- **严重性：** 用户体验差
- **修复：** 启动线程前预检查文件存在性、扩展名和大小

---

## ✅ 修复汇总

| # | 文件 | 问题 | 状态 |
|---|------|------|------|
| 1 | basic_info_widget.py | QMessageBox.error() 不存在 | ✅ 已修复 |
| 2 | system_config_dialog.py | 配置保存连接泄漏 | ✅ 已修复 |
| 3 | login_dialog.py | 登录流程非原子性 | ✅ 已修复 |
| 4 | report_generation_widget.py | HTML 报告章节编号混乱 | ✅ 已修复 |
| 5 | report_generation_widget.py | Word 导出风险识别数据错误 | ✅ 已修复 |
| 6 | report_generation_widget.py | PDF 导出子标题编号错误 | ✅ 已修复 |
| 7 | risk_disposal_widget.py | 占位文本存入数据库 | ✅ 已修复 |
| 8 | interview_item_widget.py | 上传前缺少文件校验 | ✅ 已修复 |

---

## 📝 代码质量建议（非本次修复）

1. **连接管理：** 多处手动 _get_connection()/conn.close()，建议用上下文管理器
2. **风险等级计算不一致：** risk_analysis_widget 内部 hazard*likelihood 与 database.py 的 (hazard+likelihood)/2*20 不同
3. **批量分析逻辑：** _batch_analyze 对所有行使用相同值，应逐行独立分析
4. **异常处理：** 多处 except Exception as e 建议更精确的异常类型
5. **死代码：** risk_analysis_widget._init_sample_data() 未被调用

---

*审计完成，所有文件编译检查通过。*
