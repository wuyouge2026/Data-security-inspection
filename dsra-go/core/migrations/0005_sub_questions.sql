-- 0005_sub_questions.sql
-- F1 增强：多问题题项拆为独立子问题，每个子问题有独立的判定/佐证/备注。
-- 移除 UNIQUE(project_id, item_id) 约束，新增 sub_index 列区分同题项的不同子问题。

CREATE TABLE interview_results_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    item_id INTEGER NOT NULL,
    sub_index INTEGER NOT NULL DEFAULT 0,
    target_type TEXT DEFAULT '企业' CHECK (target_type IN ('企业', '业务系统', '个人信息')),
    result TEXT NOT NULL CHECK (result IN ('符合', '部分符合', '不符合', '不适用')),
    risk_level TEXT,
    notes TEXT,
    created_by INTEGER,
    updated_by INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (item_id) REFERENCES interview_items(id),
    FOREIGN KEY (created_by) REFERENCES users(id),
    FOREIGN KEY (updated_by) REFERENCES users(id)
);

INSERT INTO interview_results_new (id, project_id, item_id, sub_index, target_type, result, risk_level, notes, created_by, updated_by, created_at, updated_at)
SELECT id, project_id, item_id, 0, target_type, result, risk_level, notes, created_by, updated_by, created_at, updated_at FROM interview_results;

DROP TABLE interview_results;
ALTER TABLE interview_results_new RENAME TO interview_results;

CREATE INDEX IF NOT EXISTS idx_interview_results_project_id ON interview_results(project_id);
CREATE INDEX IF NOT EXISTS idx_interview_results_item_id ON interview_results(item_id);
CREATE INDEX IF NOT EXISTS idx_interview_results_result ON interview_results(result);
CREATE UNIQUE INDEX IF NOT EXISTS idx_interview_results_unique ON interview_results(project_id, item_id, sub_index);
CREATE INDEX IF NOT EXISTS idx_interview_results_sub ON interview_results(project_id, item_id, sub_index);
