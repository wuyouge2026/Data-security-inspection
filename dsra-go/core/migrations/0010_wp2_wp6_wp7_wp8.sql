-- 0010_wp2_wp6_wp7_wp8.sql
-- WP2：分类分级草稿流水线（status 列，对齐 Python 方案 migration）
ALTER TABLE data_classification ADD COLUMN status TEXT NOT NULL DEFAULT 'confirmed';
-- WP2：推荐理由与置信度（草稿落库随行）
ALTER TABLE data_classification ADD COLUMN recommend_reason TEXT;
ALTER TABLE data_classification ADD COLUMN recommend_confidence TEXT;
-- WP6：题库多标准绑定
ALTER TABLE projects ADD COLUMN questionbank_id TEXT NOT NULL DEFAULT 'gbt45577_2025';
-- WP7：复评计划表
CREATE TABLE IF NOT EXISTS reassessment_plans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    planned_date DATE NOT NULL,
    scope_note TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','done','cancelled')),
    created_by INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);
-- WP8：报告导出哈希落库（防篡改对账）
ALTER TABLE report_history ADD COLUMN file_hash TEXT;
