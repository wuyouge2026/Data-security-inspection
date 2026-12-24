-- 0003_whitelist.sql
-- F2 融合阶段二：白名单管理（误报抑制与例外管理，评估报告 5.3 / 手册功能 9）。

CREATE TABLE IF NOT EXISTS whitelist_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL DEFAULT 0,
    rule_type TEXT NOT NULL CHECK (rule_type IN ('ip', 'port', 'url', 'regex')),
    pattern TEXT NOT NULL,
    note TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    hit_count INTEGER NOT NULL DEFAULT 0,
    effective_from DATE,
    effective_until DATE,
    created_by INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_whitelist_project ON whitelist_rules(project_id);
CREATE INDEX IF NOT EXISTS idx_whitelist_type ON whitelist_rules(rule_type);
