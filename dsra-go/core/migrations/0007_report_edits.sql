-- 0007_report_edits.sql
-- 报告编辑能力补齐（对齐 Python 报告生成界面的预览/编辑）：
-- 评估员按章节登记补充说明，装配报告时并入第 9 章"评估员补充说明"。

CREATE TABLE IF NOT EXISTS report_edits (
    project_id INTEGER NOT NULL,
    chapter    TEXT NOT NULL,
    content    TEXT NOT NULL,
    updated_by INTEGER,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (project_id, chapter),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);
