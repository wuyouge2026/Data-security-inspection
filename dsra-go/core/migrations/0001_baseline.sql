-- 0001_baseline.sql
-- DSRA Go 版基线 schema = Python 版当前 schema（27 表 + 索引）忠实转录。
-- 使用 IF NOT EXISTS：对全新库与既有 Python 版库（user_version=0 且表已存在）均幂等，
-- 这是"打开旧 Python 库并升级"兼容路径（开发方案 3.2/S3）。
-- 来源：dsra_software/database.py::_init_database（2026-11-09 时点）

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'evaluator')),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,
    is_active BOOLEAN DEFAULT 1
);

CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    organization TEXT NOT NULL,
    organization_code TEXT,
    address TEXT,
    contact_person TEXT,
    contact_phone TEXT,
    data_security_officer TEXT,
    personal_info_officer TEXT,
    organization_type TEXT,
    industry TEXT,
    operating_region TEXT,
    foreign_capital BOOLEAN,
    assessment_start_date DATE,
    assessment_end_date DATE,
    assessment_scope TEXT,
    assessment_type TEXT DEFAULT '自评估',
    involves_important_data INTEGER DEFAULT 0,
    involves_core_data INTEGER DEFAULT 0,
    involves_personal_info INTEGER DEFAULT 0,
    data_exit INTEGER DEFAULT 0,
    created_by INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    status TEXT DEFAULT 'draft',
    FOREIGN KEY (created_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS assessment_team (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    department TEXT,
    position TEXT,
    role TEXT NOT NULL,
    task_allocation TEXT,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS business_systems (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    data_types TEXT,
    user_scale TEXT,
    topology_image_path TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS data_classification (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    data_name TEXT NOT NULL,
    data_category TEXT,
    data_level TEXT,
    data_volume TEXT,
    storage_location TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS data_activities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    activity_type TEXT NOT NULL,
    activity_description TEXT,
    data_subject TEXT,
    data_content TEXT,
    processing_purpose TEXT,
    legal_basis TEXT,
    security_measures TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS security_measures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    measure_type TEXT NOT NULL,
    measure_name TEXT NOT NULL,
    implementation_status TEXT,
    description TEXT,
    evaluation_date DATE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS security_incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    incident_name TEXT NOT NULL,
    incident_date DATE,
    incident_content TEXT,
    incident_result TEXT,
    handling_measures TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS risks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    risk_dimension TEXT NOT NULL,
    risk_category TEXT NOT NULL,
    risk_description TEXT NOT NULL,
    risk_source TEXT,
    affected_assets TEXT,
    current_measures TEXT,
    risk_type TEXT,
    related_activities TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_by INTEGER,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (created_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS risk_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    risk_id INTEGER NOT NULL UNIQUE,
    hazard_level INTEGER,
    likelihood INTEGER,
    risk_score REAL,
    risk_level TEXT,
    analysis_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    analyzed_by INTEGER,
    FOREIGN KEY (risk_id) REFERENCES risks(id) ON DELETE CASCADE,
    FOREIGN KEY (analyzed_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS risk_disposal (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    risk_id INTEGER NOT NULL UNIQUE,
    disposal_measures TEXT NOT NULL,
    priority TEXT,
    responsible_person TEXT,
    deadline DATE,
    completion_status TEXT DEFAULT 'pending',
    completion_date DATE,
    residual_risk TEXT,
    recheck_level TEXT,
    FOREIGN KEY (risk_id) REFERENCES risks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS interviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    interview_date DATE NOT NULL,
    interviewee_name TEXT NOT NULL,
    interviewee_position TEXT,
    interview_dimension TEXT NOT NULL,
    interview_content TEXT NOT NULL,
    identified_risks TEXT,
    interviewer INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (interviewer) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS operation_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    operation_type TEXT NOT NULL,
    operation_module TEXT NOT NULL,
    operation_content TEXT,
    operation_result TEXT,
    ip_address TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS report_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    report_version TEXT NOT NULL,
    report_path TEXT NOT NULL,
    generated_by INTEGER,
    generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (generated_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS system_config (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    config_key TEXT UNIQUE NOT NULL,
    config_value TEXT NOT NULL,
    description TEXT,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS interview_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_code TEXT UNIQUE NOT NULL,
    major_category TEXT,
    sub_category TEXT,
    content TEXT,
    assessment_object TEXT,
    risk_description TEXT,
    solution TEXT
);

CREATE TABLE IF NOT EXISTS interview_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    item_id INTEGER NOT NULL,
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
    FOREIGN KEY (updated_by) REFERENCES users(id),
    UNIQUE(project_id, item_id)
);

CREATE TABLE IF NOT EXISTS evidence_materials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    result_id INTEGER NOT NULL,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_size INTEGER,
    file_type TEXT,
    upload_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    uploaded_by INTEGER,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (result_id) REFERENCES interview_results(id) ON DELETE CASCADE,
    FOREIGN KEY (uploaded_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS data_asset_structured (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    app_system TEXT,
    database_name TEXT,
    table_name TEXT,
    field_name TEXT,
    field_description TEXT,
    data_volume TEXT,
    data_owner TEXT,
    data_user TEXT,
    data_manager TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS data_asset_unstructured (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    file_path TEXT,
    file_name TEXT NOT NULL,
    file_description TEXT,
    file_format TEXT,
    file_volume TEXT,
    file_owner TEXT,
    file_user TEXT,
    file_manager TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS data_asset_business_mapping (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    business_category TEXT,
    business_line TEXT,
    business_activity TEXT,
    business_info_name TEXT,
    structured_mapping TEXT,
    unstructured_mapping TEXT,
    data_item_description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS data_asset_assignment (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    data_code TEXT,
    data_name TEXT NOT NULL,
    data_owner TEXT,
    location TEXT,
    data_scale_count TEXT,
    data_scale_capacity TEXT,
    security_level TEXT,
    importance_level TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS data_asset_processing_scene (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    scene_code TEXT,
    business_line TEXT,
    business_activity TEXT,
    subject TEXT,
    environment TEXT,
    data_processing_activity TEXT,
    business_flow_description TEXT,
    business_info_name TEXT,
    dataset_description TEXT,
    involved_systems TEXT,
    lifecycle_description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS data_asset_flow (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    scene_code TEXT,
    business_info_name TEXT,
    dataset_description TEXT,
    data_source TEXT,
    data_destination TEXT,
    data_structure TEXT,
    exchange_protocol TEXT,
    exchange_interface TEXT,
    exchange_type TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS data_flow_diagrams (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL UNIQUE,
    title TEXT,
    nodes_json TEXT NOT NULL,
    edges_json TEXT NOT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS data_asset_security_measures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    measure_code TEXT,
    measure_name TEXT NOT NULL,
    measure_description TEXT,
    related_scene TEXT,
    measure_type TEXT,
    measure_effectiveness TEXT,
    evaluation_status TEXT,
    rectification_status TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tech_check_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    check_type TEXT NOT NULL DEFAULT 'unknown',
    source_type TEXT NOT NULL DEFAULT 'manual_import',
    file_name TEXT NOT NULL,
    file_hash TEXT,
    rule_set_names TEXT,
    rule_set_version TEXT,
    summary TEXT,
    item_verdicts TEXT,
    findings TEXT,
    file_error TEXT,
    review_status TEXT NOT NULL DEFAULT 'pending_review' CHECK (review_status IN ('pending_review', 'confirmed', 'rejected')),
    reviewed_by INTEGER,
    reviewed_at TIMESTAMP,
    created_by INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (created_by) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_projects_created_by ON projects(created_by);
CREATE INDEX IF NOT EXISTS idx_projects_status ON projects(status);
CREATE INDEX IF NOT EXISTS idx_projects_created_at ON projects(created_at);
CREATE INDEX IF NOT EXISTS idx_interview_results_project_id ON interview_results(project_id);
CREATE INDEX IF NOT EXISTS idx_interview_results_item_id ON interview_results(item_id);
CREATE INDEX IF NOT EXISTS idx_interview_results_result ON interview_results(result);
CREATE INDEX IF NOT EXISTS idx_interview_items_major_category ON interview_items(major_category);
CREATE INDEX IF NOT EXISTS idx_interview_items_sub_category ON interview_items(sub_category);
CREATE INDEX IF NOT EXISTS idx_evidence_materials_result_id ON evidence_materials(result_id);
CREATE INDEX IF NOT EXISTS idx_evidence_materials_project_id ON evidence_materials(project_id);
CREATE INDEX IF NOT EXISTS idx_tech_check_results_project_id ON tech_check_results(project_id);
CREATE INDEX IF NOT EXISTS idx_tech_check_results_review_status ON tech_check_results(review_status);
CREATE INDEX IF NOT EXISTS idx_risks_project_id ON risks(project_id);
CREATE INDEX IF NOT EXISTS idx_risks_dimension ON risks(risk_dimension);
CREATE INDEX IF NOT EXISTS idx_operation_logs_user_id ON operation_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_operation_logs_created_at ON operation_logs(created_at);
