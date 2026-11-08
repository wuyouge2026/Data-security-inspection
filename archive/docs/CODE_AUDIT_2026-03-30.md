# DSRAv2.0 代码审计报告 — 2026-03-30

**审计路径：** D:\Thinkpad\桌面\新的\DSRAv2.0\WorkBuddy\dsra_software  
**文件总数：** 18 个 Python 源文件  
**编译状态：** ✅ 全部 18 个文件编译通过  
**功能测试：** ✅ 全部通过

---

## 🔴 严重问题（本次发现并修复）

### 1. 数据库锁泄漏 — 所有 UI 文件
**严重性：** 崩溃/死锁（导致软件退出）

**根本原因：** 所有 UI 文件直接调用 `conn.close()` 而不是 `_close_conn(conn)`。`_close_conn()` 会释放锁；`conn.close()` 只关闭连接，锁不会被释放，导致：
- 后续数据库操作全部被阻塞
- 多次操作后 RLock 达到最大递归深度，程序崩溃退出

**受影响的文件（22 处）：**

| 文件 | 直接 conn.close() 数量 |
|------|----------------------|
| basic_info_widget.py | 3 |
| login_dialog.py | 1 |
| report_generation_widget.py | 3 |
| risk_analysis_widget.py | 3 |
| risk_disposal_widget.py | 3 |
| risk_identification_widget.py | 6 |
| system_config_dialog.py | 3 |

**修复：** `conn.close()` → `self.db._close_conn(conn)`（或 `self.db_manager._close_conn(conn)`）

---

### 2. login_dialog.py — 游标遍历后执行写操作 + 双重获取锁
**严重性：** 崩溃（用户名/密码验证永远失败）

**根本原因：**
1. `cursor.fetchone()` 读取用户记录后，游标已到末尾
2. 接着执行 `cursor.execute(UPDATE users...)` → 更新失败
3. 然后调用 `self.db.log_operation()` → 内部调用 `_get_connection()` → 尝试获取锁 → **死锁**（当前连接持有的锁还没释放）
4. 最终返回 `None`，用户永远登录失败

**修复：** 重写 `_authenticate_user()` 方法：
- 在每个 return 前调用 `_close_conn(conn)`
- 使用同一个游标执行 UPDATE 和 INSERT（日志）
- 用 `finally` 块统一处理

---

### 3. interview_item_widget.py — `_save_result()` 直接调用 `_get_connection()`
**严重性：** 崩溃（访谈评估保存时卡顿或退出）

**修复：** 使用 `with self.db_manager._conn_ctx() as conn:` 上下文管理器

---

## ✅ 性能优化（本次实施）

### 1. 数据库连接管理优化
- `_get_connection()` 获取 RLock 保护
- `_close_conn(conn)` 提交并释放锁
- `_get_connection_unlocked()` 后台线程专用（无锁）
- `get_interview_items_unlocked()` / `get_interview_results_unlocked()` 后台线程专用方法

### 2. UI 后台线程加载
- `AssessmentItemsLoader(QThread)` 后台线程加载评估项
- `_batch_render_items()` 分批渲染，每批 20 项，5ms 间隔让出 UI 线程
- 加载中禁用保存按钮，防止误操作

---

## ✅ 修复汇总

| # | 文件 | 问题 | 状态 |
|---|------|------|------|
| 1 | basic_info_widget.py | 3 处 conn.close() 锁泄漏 | ✅ 已修复 |
| 2 | login_dialog.py | 游标遍历后写操作 + 双重锁死锁 | ✅ 已修复 |
| 3 | report_generation_widget.py | 3 处 conn.close() 锁泄漏 | ✅ 已修复 |
| 4 | risk_analysis_widget.py | 3 处 conn.close() 锁泄漏 | ✅ 已修复 |
| 5 | risk_disposal_widget.py | 3 处 conn.close() 锁泄漏 | ✅ 已修复 |
| 6 | risk_identification_widget.py | 6 处 conn.close() 锁泄漏 | ✅ 已修复 |
| 7 | system_config_dialog.py | 3 处 conn.close() 锁泄漏 | ✅ 已修复 |
| 8 | interview_item_widget.py | _save_result 直接调用 _get_connection | ✅ 已修复 |
| 9 | database.py | 初始化方法未设置 row_factory | ✅ 已修复 |

## 测试验证

```
[1/6] All imports OK
[2/6] DB init OK
  get_interview_items: 160 items OK
  get_interview_results(1): 0 OK
  get_interview_items_unlocked: 160 OK
  get_interview_results_unlocked(1): 0 OK
[3/6] Concurrent access OK (5 threads)
[4/6] create_default_admin: False OK (admin already exists)
[5/6] Admin user exists: True OK
[6/6] All UI imports OK
=== All tests PASSED ===
```

---

## 📝 其他待优化项（非本次）

1. **批量保存性能**：批量保存访谈结果时，每条记录单独开启/关闭连接（N+1 问题）
2. **虚拟滚动表格**：大量数据行时 QTableWidget 性能下降，建议迁移到 QTableView + QAbstractTableModel
3. **报告生成**：大型报告生成时一次性加载全部数据，建议流式生成
4. **缓存策略**：数据库查询结果可增加 LRU 缓存（如评估项列表等只读数据）
