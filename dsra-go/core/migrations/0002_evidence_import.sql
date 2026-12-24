-- 0002_evidence_import.sql
-- F1 融合阶段一：工具箱检测证据导入（DSRA-PLAN-2026-001 5.2 / DSRA-FEAS-2026-001 附录 B）
-- 证据交换 JSON Schema 的落库承载：导入批次 + 逐条 finding（草稿，须人工复核）。

CREATE TABLE IF NOT EXISTS evidence_imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    source_name TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    producer_product TEXT,
    producer_version TEXT,
    generated_at TEXT,
    assets_json TEXT,
    raw_file_path TEXT,
    imported_by INTEGER,
    imported_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (imported_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS evidence_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    import_id INTEGER NOT NULL,
    project_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT,
    item_code TEXT,
    verdict TEXT NOT NULL,
    severity_hint TEXT,
    summary_text TEXT,
    detail_text TEXT,
    target_json TEXT,
    raw_ref TEXT,
    review_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (review_status IN ('pending', 'confirmed', 'rejected')),
    reviewed_by INTEGER,
    reviewed_at TIMESTAMP,
    risk_id INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (import_id) REFERENCES evidence_imports(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (risk_id) REFERENCES risks(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_evidence_findings_import ON evidence_findings(import_id);
CREATE INDEX IF NOT EXISTS idx_evidence_findings_project ON evidence_findings(project_id);
CREATE INDEX IF NOT EXISTS idx_evidence_findings_status ON evidence_findings(review_status);
