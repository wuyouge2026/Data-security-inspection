-- 0004_nvd.sql
-- F3 融合阶段三：NVD 漏洞库离线导入（仅离线导入，不做在线同步——与部署形态一致）。

CREATE TABLE IF NOT EXISTS nvd_cves (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT UNIQUE NOT NULL,
    description TEXT,
    published TEXT,
    cpe_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nvd_cve_id ON nvd_cves(cve_id);

-- 组件注册（可选组件协议：manifest 探测 + 诊断降级）
CREATE TABLE IF NOT EXISTS component_status (
    name TEXT PRIMARY KEY,
    version TEXT,
    capabilities TEXT,
    available INTEGER NOT NULL DEFAULT 0,
    last_probe_at TIMESTAMP,
    diagnostic TEXT
);
