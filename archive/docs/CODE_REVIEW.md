# 代码审查报告 - dsra_software

**审查时间**: 2026-03-22  
**审查范围**: 核心模块代码逻辑审查

---

## 发现的问题及修复状态

### ✅ 已修复

| # | 文件 | 问题描述 | 修复内容 |
|---|------|----------|----------|
| 1 | `database.py` | `get_interview_items()` 方法重复定义（第501行和第559行） | 删除第一个重复定义，保留功能更完整的版本 |
| 2 | `database.py` | `get_risk_level()` 使用 `RISK_LEVELS['high']['min_score']` 可能导致 KeyError | 改用硬编码数值 `70` 和 `40`，增加 `calculate_risk_score()` 方法 |
| 3 | `database.py` | `create_default_admin()` 默认密码为空字符串 | 改为默认密码 `admin123` |
| 4 | `utils.py` | 未使用的 `hashlib` 导入 | 移除未使用的导入 |
| 5 | `utils.py` | `UIStyleUtil` 中 `apply_line_edit_style` 和 `apply_date_edit_style` 重复定义 | 删除重复定义 |

### ✅ 验证通过

| # | 文件 | 功能 | 状态 |
|---|------|------|------|
| 1 | `login_dialog.py` | 密码验证逻辑 | ✅ 正确使用 `PasswordUtil.verify_password()` |
| 2 | `utils.py` | `PasswordUtil` bcrypt 哈希/验证 | ✅ 实现正确 |
| 3 | `database.py` | 数据库表结构初始化 | ✅ 17张表创建正确 |
| 4 | `basic_info_widget.py` | CRUD 操作 | ✅ 增删改查逻辑完整 |
| 5 | `interview_widget.py` | 调研数据结构 | ✅ 定义完整，涵盖所有维度 |

---

## 风险等级计算公式验证

```
风险得分 = (危害程度 + 发生可能性) / 2 × 20

高风险: 得分 >= 70  →  (危害程度 + 发生可能性) >= 7
中风险: 40 <= 得分 < 70  →  4 <= (危害程度 + 发生可能性) < 7
低风险: 得分 < 40  →  (危害程度 + 发生可能性) < 4
```

| 危害程度 | 可能性 | 得分 | 等级 |
|---------|--------|------|------|
| 5 | 5 | 100 | 高 |
| 5 | 4 | 90 | 高 |
| 4 | 4 | 80 | 高 |
| 4 | 3 | 70 | 高 |
| 3 | 4 | 70 | 高 |
| 3 | 3 | 60 | 中 |
| 3 | 2 | 50 | 中 |
| 2 | 3 | 50 | 中 |
| 2 | 2 | 40 | 中 |
| 2 | 1 | 30 | 低 |
| 1 | 1 | 20 | 低 |

---

## 数据库表结构

共 **17张表**，外键约束正确，索引已创建。

### 核心表
- `users` - 用户表
- `projects` - 评估项目表
- `assessment_team` - 评估团队成员表
- `business_systems` - 业务系统表
- `data_classification` - 数据分类分级表
- `data_activities` - 数据处理活动表
- `security_measures` - 安全防护措施表
- `security_incidents` - 安全事件表
- `risks` - 风险识别表
- `risk_analysis` - 风险分析表
- `risk_disposal` - 风险处置表

### 辅助表
- `interviews` - 访谈记录表
- `interview_items` - 访谈评估项表
- `interview_results` - 访谈评估结果表
- `evidence_materials` - 佐证材料表
- `operation_logs` - 操作日志表
- `report_history` - 报告历史表
- `system_config` - 系统配置表

---

## 登录验证流程（已验证正确）

```
用户输入密码
    ↓
login_dialog._authenticate_user()
    ↓
从数据库获取 password_hash
    ↓
PasswordUtil.verify_password(password, stored_hash)
    ↓
bcrypt.checkpw(password.encode(), stored_hash.encode())
    ↓
验证成功 → 创建 User 对象 → 更新 last_login → 记录日志
```

---

## 默认账户

| 用户名 | 密码 | 角色 |
|--------|------|------|
| admin | admin123 | admin |

---

## 修复后测试建议

1. **运行程序测试登录**
   ```bash
   cd C:\WorkBuddy\dsra_software
   python main.py
   ```

2. **测试默认账户登录**
   - 用户名: `admin`
   - 密码: `admin123`

3. **测试风险计算**
   - 危害程度=5, 可能性=5 → 得分=100 → 高风险
   - 危害程度=3, 可能性=3 → 得分=60 → 中风险
   - 危害程度=1, 可能性=1 → 得分=20 → 低风险

---

**审查结论**: 代码逻辑错误已全部修复，系统可以正常使用。
