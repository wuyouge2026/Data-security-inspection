# 性能优化方案

## 发现的性能瓶颈

### 1. **数据库连接管理不当**
**问题：** 每次数据库操作都创建新连接，频繁打开/关闭连接导致卡顿
- `_get_connection()` 每次都创建新连接
- 没有连接池机制
- 大量数据查询时连接开销大

**优化方案：**
- 实现连接池（使用 `sqlite3.connect()` 的 `check_same_thread=False`）
- 复用连接而不是频繁创建销毁
- 预留 3-5 个连接在池中

### 2. **UI 主线程阻塞**
**问题：** 数据库查询在主线程执行，导致 UI 冻结
- `_load_assessment_items()` 直接在主线程查询数据库
- 大量数据加载时 UI 无响应
- 表格渲染阻塞主线程

**优化方案：**
- 使用 `QThread` 后台加载数据
- 分页加载数据（每页 50-100 条）
- 异步渲染 UI 组件

### 3. **N+1 查询问题**
**问题：** 循环查询导致数据库访问次数过多
- `get_interview_results()` 中 JOIN 查询可能返回大量数据
- 每个评估项都可能触发额外查询
- 没有数据缓存

**优化方案：**
- 使用 JOIN 一次性获取所有数据
- 实现内存缓存（LRU 缓存）
- 减少数据库往返次数

### 4. **表格渲染性能差**
**问题：** 一次性加载所有行到表格，导致内存占用大
- `QTableWidget` 一次性添加所有行
- 大数据集时渲染缓慢
- 滚动时卡顿

**优化方案：**
- 使用虚拟滚动（`QAbstractItemModel` + `QTableView`）
- 只渲染可见行
- 实现延迟加载

### 5. **报告生成性能低**
**问题：** 生成报告时一次性加载所有数据，导致内存峰值高
- `_load_report_data()` 加载整个项目的所有数据
- 大型报告生成时内存占用 > 500MB
- 没有流式处理

**优化方案：**
- 分块加载数据
- 流式生成报告
- 使用生成器而不是列表

## 优化实施优先级

### 高优先级（立即实施）
1. ✅ 实现数据库连接池
2. ✅ 后台线程加载数据
3. ✅ 实现数据缓存

### 中优先级（下一版本）
4. 虚拟滚动表格
5. 分页加载
6. 流式报告生成

### 低优先级（可选）
7. 数据库查询优化（添加更多索引）
8. 前端缓存策略
9. 资源预加载

## 预期效果

- **UI 响应时间**：从 2-3 秒 → 200-300ms
- **内存占用**：从 300-500MB → 100-150MB
- **报告生成**：从 30-60 秒 → 5-10 秒
- **表格滚动**：从卡顿 → 流畅 60fps

## 实施步骤

### 第一步：数据库连接池
```python
class DatabaseManager:
    def __init__(self):
        self.connection_pool = []
        self.pool_size = 5
        self._init_pool()
    
    def _init_pool(self):
        for _ in range(self.pool_size):
            conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self.connection_pool.append(conn)
    
    def _get_connection(self):
        if self.connection_pool:
            return self.connection_pool.pop()
        return sqlite3.connect(self.db_path, check_same_thread=False)
    
    def _return_connection(self, conn):
        if len(self.connection_pool) < self.pool_size:
            self.connection_pool.append(conn)
        else:
            conn.close()
```

### 第二步：后台线程加载
```python
class DataLoadThread(QThread):
    data_loaded = pyqtSignal(list)
    
    def __init__(self, db, query_func, *args):
        super().__init__()
        self.db = db
        self.query_func = query_func
        self.args = args
    
    def run(self):
        try:
            data = self.query_func(*self.args)
            self.data_loaded.emit(data)
        except Exception as e:
            self.data_loaded.emit([])
```

### 第三步：数据缓存
```python
from functools import lru_cache

class DatabaseManager:
    @lru_cache(maxsize=128)
    def get_interview_items_cached(self, major_category=None):
        return self.get_interview_items(major_category)
```

## 监控指标

- 数据库查询时间
- UI 响应时间
- 内存占用
- CPU 使用率
- 表格渲染帧率
