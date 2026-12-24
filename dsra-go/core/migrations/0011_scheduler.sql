-- 0011_scheduler.sql
-- 成熟 DSPM 口径：周期性发现任务调度（惰性执行：启动/仪表盘打开时到期任务串行执行，
-- 单机离线可靠优先，不引入后台线程——对齐 WP7 提醒策略）。

CREATE TABLE IF NOT EXISTS scheduled_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('tech_check','sensitive_scan','depth','layerb','batch')),
    target TEXT NOT NULL,
    interval_hours INTEGER NOT NULL DEFAULT 168,
    last_run_at TIMESTAMP,
    last_result TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    scope_ref TEXT,
    created_by INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);
