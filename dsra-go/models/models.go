// Package models 定义 DSRA 领域模型（与 Python 版 models.py 14 个 dataclass 及
// SQLite schema 对齐）与证据交换契约（评估报告 DSRA-FEAS-2026-001 附录 B）。
package models

import "time"

// User 用户（users 表）
type User struct {
	ID                 int64      `json:"id"`
	Username           string     `json:"username"`
	PasswordHash       string     `json:"-"`
	Role               string     `json:"role"` // admin | evaluator
	CreatedAt          *time.Time `json:"created_at,omitempty"`
	LastLogin          *time.Time `json:"last_login,omitempty"`
	IsActive           bool       `json:"is_active"`
	MustChangePassword bool       `json:"must_change_password"` // 首次登录须强制改密（默认口令账户）
}

// Project 评估项目（projects 表）
type Project struct {
	ID                   int64      `json:"id"`
	Name                 string     `json:"name"`
	Organization         string     `json:"organization"`
	OrganizationCode     string     `json:"organization_code,omitempty"`
	Address              string     `json:"address,omitempty"`
	ContactPerson        string     `json:"contact_person,omitempty"`
	ContactPhone         string     `json:"contact_phone,omitempty"`
	DataSecurityOfficer  string     `json:"data_security_officer,omitempty"`
	PersonalInfoOfficer  string     `json:"personal_info_officer,omitempty"`
	OrganizationType     string     `json:"organization_type,omitempty"`
	Industry             string     `json:"industry,omitempty"`
	OperatingRegion      string     `json:"operating_region,omitempty"`
	ForeignCapital       bool       `json:"foreign_capital"`
	AssessmentStartDate  string     `json:"assessment_start_date,omitempty"`
	AssessmentEndDate    string     `json:"assessment_end_date,omitempty"`
	AssessmentScope      string     `json:"assessment_scope,omitempty"`
	AssessmentType       string     `json:"assessment_type,omitempty"` // 默认 '自评估'
	InvolvesImportantData bool      `json:"involves_important_data"`
	InvolvesCoreData     bool       `json:"involves_core_data"`
	InvolvesPersonalInfo bool       `json:"involves_personal_info"`
	DataExit             bool       `json:"data_exit"`
	IsCII                bool       `json:"is_cii"` // 决策④：是否关键信息基础设施（审计链国家层专属触发）
	CreatedBy            int64      `json:"created_by,omitempty"`
	CreatedAt            *time.Time `json:"created_at,omitempty"`
	UpdatedAt            *time.Time `json:"updated_at,omitempty"`
	Status               string     `json:"status,omitempty"`
}

// AssessmentTeamMember 评估团队成员（assessment_team 表）
type AssessmentTeamMember struct {
	ID             int64  `json:"id"`
	ProjectID      int64  `json:"project_id"`
	Name           string `json:"name"`
	Department     string `json:"department,omitempty"`
	Position       string `json:"position,omitempty"`
	Role           string `json:"role"`
	TaskAllocation string `json:"task_allocation,omitempty"`
}

// BusinessSystem 业务系统（business_systems 表）
type BusinessSystem struct {
	ID                int64      `json:"id"`
	ProjectID         int64      `json:"project_id"`
	Name              string     `json:"name"`
	Description       string     `json:"description,omitempty"`
	DataTypes         string     `json:"data_types,omitempty"`
	UserScale         string     `json:"user_scale,omitempty"`
	TopologyImagePath string     `json:"topology_image_path,omitempty"`
	CreatedAt         *time.Time `json:"created_at,omitempty"`
}

// DataClassification 数据分类分级（data_classification 表）
type DataClassification struct {
	ID              int64      `json:"id"`
	ProjectID       int64      `json:"project_id"`
	DataName        string     `json:"data_name"`
	DataCategory    string     `json:"data_category,omitempty"`
	DataLevel       string     `json:"data_level,omitempty"`
	DataVolume      string     `json:"data_volume,omitempty"`
	StorageLocation string     `json:"storage_location,omitempty"`
	CreatedAt       *time.Time `json:"created_at,omitempty"`
}

// DataActivity 数据处理活动（data_activities 表）
type DataActivity struct {
	ID                int64      `json:"id"`
	ProjectID         int64      `json:"project_id"`
	ActivityType      string     `json:"activity_type"`
	ActivityDescription string    `json:"activity_description,omitempty"`
	DataSubject       string     `json:"data_subject,omitempty"`
	DataContent       string     `json:"data_content,omitempty"`
	ProcessingPurpose string     `json:"processing_purpose,omitempty"`
	LegalBasis        string     `json:"legal_basis,omitempty"`
	SecurityMeasures  string     `json:"security_measures,omitempty"`
	CreatedAt         *time.Time `json:"created_at,omitempty"`
}

// SecurityMeasure 安全防护措施（security_measures 表）
type SecurityMeasure struct {
	ID                  int64      `json:"id"`
	ProjectID           int64      `json:"project_id"`
	MeasureType         string     `json:"measure_type"`
	MeasureName         string     `json:"measure_name"`
	ImplementationStatus string    `json:"implementation_status,omitempty"`
	Description         string     `json:"description,omitempty"`
	EvaluationDate      string     `json:"evaluation_date,omitempty"`
	CreatedAt           *time.Time `json:"created_at,omitempty"`
}

// SecurityIncident 安全事件（security_incidents 表）
type SecurityIncident struct {
	ID               int64      `json:"id"`
	ProjectID        int64      `json:"project_id"`
	IncidentName     string     `json:"incident_name"`
	IncidentDate     string     `json:"incident_date,omitempty"`
	IncidentContent  string     `json:"incident_content,omitempty"`
	IncidentResult   string     `json:"incident_result,omitempty"`
	HandlingMeasures string     `json:"handling_measures,omitempty"`
	CreatedAt        *time.Time `json:"created_at,omitempty"`
}

// Risk 风险识别（risks 表）
type Risk struct {
	ID              int64      `json:"id"`
	ProjectID       int64      `json:"project_id"`
	RiskDimension   string     `json:"risk_dimension"`
	RiskCategory    string     `json:"risk_category"`
	RiskDescription string     `json:"risk_description"`
	RiskSource      string     `json:"risk_source,omitempty"`
	AffectedAssets  string     `json:"affected_assets,omitempty"`
	CurrentMeasures string     `json:"current_measures,omitempty"`
	RiskType        string     `json:"risk_type,omitempty"`
	RelatedActivities string    `json:"related_activities,omitempty"`
	CreatedAt       *time.Time `json:"created_at,omitempty"`
	CreatedBy       int64      `json:"created_by,omitempty"`
}

// RiskAnalysis 风险分析（risk_analysis 表）
type RiskAnalysis struct {
	ID           int64      `json:"id"`
	RiskID       int64      `json:"risk_id"`
	HazardLevel  int        `json:"hazard_level"`
	Likelihood   int        `json:"likelihood"`
	RiskScore    float64    `json:"risk_score"`
	RiskLevel    string     `json:"risk_level"`
	AnalysisDate *time.Time `json:"analysis_date,omitempty"`
	AnalyzedBy   int64      `json:"analyzed_by,omitempty"`
}

// RiskDisposal 风险处置（risk_disposal 表）
type RiskDisposal struct {
	ID               int64  `json:"id"`
	RiskID           int64  `json:"risk_id"`
	DisposalMeasures string `json:"disposal_measures"`
	Priority         string `json:"priority,omitempty"`
	ResponsiblePerson string `json:"responsible_person,omitempty"`
	Deadline         string `json:"deadline,omitempty"`
	CompletionStatus string `json:"completion_status,omitempty"` // 默认 pending
	CompletionDate   string `json:"completion_date,omitempty"`
	ResidualRisk     string `json:"residual_risk,omitempty"`
	RecheckLevel     string `json:"recheck_level,omitempty"`
}

// Interview 访谈记录（interviews 表）
type Interview struct {
	ID                 int64      `json:"id"`
	ProjectID          int64      `json:"project_id"`
	InterviewDate      string     `json:"interview_date"`
	IntervieweeName    string     `json:"interviewee_name"`
	IntervieweePosition string    `json:"interviewee_position,omitempty"`
	InterviewDimension string     `json:"interview_dimension"`
	InterviewContent   string     `json:"interview_content"`
	IdentifiedRisks    string     `json:"identified_risks,omitempty"`
	Interviewer        int64      `json:"interviewer,omitempty"`
	CreatedAt          *time.Time `json:"created_at,omitempty"`
}

// OperationLog 操作日志（operation_logs 表）
type OperationLog struct {
	ID               int64      `json:"id"`
	UserID           int64      `json:"user_id"`
	OperationType    string     `json:"operation_type"`
	OperationModule  string     `json:"operation_module"`
	OperationContent string     `json:"operation_content,omitempty"`
	OperationResult  string     `json:"operation_result,omitempty"`
	IPAddress        string     `json:"ip_address,omitempty"`
	PrevHash         string     `json:"prev_hash,omitempty"`
	SelfHash         string     `json:"self_hash,omitempty"`
	CreatedAt        *time.Time `json:"created_at,omitempty"`
}

// ReportHistory 报告历史（report_history 表）
type ReportHistory struct {
	ID          int64      `json:"id"`
	ProjectID   int64      `json:"project_id"`
	ReportVersion string   `json:"report_version"`
	ReportPath  string     `json:"report_path"`
	GeneratedBy int64      `json:"generated_by,omitempty"`
	GeneratedAt *time.Time `json:"generated_at,omitempty"`
}

// SystemConfig 系统配置（system_config 表）
type SystemConfig struct {
	ID          int64      `json:"id"`
	ConfigKey   string     `json:"config_key"`
	ConfigValue string     `json:"config_value"`
	Description string     `json:"description,omitempty"`
	UpdatedAt   *time.Time `json:"updated_at,omitempty"`
}

// InterviewItem 访谈评估项（interview_items 表；对应题库 JSON 七字段）
type InterviewItem struct {
	ID                int64  `json:"id"`
	ItemCode          string `json:"item_code"`
	MajorCategory     string `json:"major_category,omitempty"`
	SubCategory       string `json:"sub_category,omitempty"`
	Content           string `json:"content,omitempty"`
	AssessmentObject  string `json:"assessment_object,omitempty"`
	RiskDescription   string `json:"risk_description,omitempty"`
	Solution          string `json:"solution,omitempty"`
	Level             string `json:"level,omitempty"`              // 层面：企业层面/系统层面（运行时计算，非库列）
	LevelReason       string `json:"level_reason,omitempty"`       // 归类理由（可选展示）
}

// InterviewResult 访谈评估结果（interview_results 表）
type InterviewResult struct {
	ID         int64      `json:"id"`
	ProjectID  int64      `json:"project_id"`
	ItemID     int64      `json:"item_id"`
	SubIndex   int        `json:"sub_index"`
	// ItemCode 兼容按题号提交（导入场景）；入库前经仓储解析为 item_id
	ItemCode   string     `json:"item_code,omitempty"`
	TargetType string     `json:"target_type,omitempty"` // 企业 | 业务系统 | 个人信息
	Result     string     `json:"result"`                // 符合 | 部分符合 | 不符合 | 不适用
	RiskLevel  string     `json:"risk_level,omitempty"`
	Notes      string     `json:"notes,omitempty"`
	CreatedBy  int64      `json:"created_by,omitempty"`
	UpdatedBy  int64      `json:"updated_by,omitempty"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
}

// EvidenceMaterial 佐证材料（evidence_materials 表）
type EvidenceMaterial struct {
	ID         int64      `json:"id"`
	ProjectID  int64      `json:"project_id"`
	ResultID   int64      `json:"result_id"`
	FileName   string     `json:"file_name"`
	FilePath   string     `json:"file_path"`
	FileSize   int64      `json:"file_size,omitempty"`
	FileType   string     `json:"file_type,omitempty"`
	UploadTime *time.Time `json:"upload_time,omitempty"`
	UploadedBy int64      `json:"uploaded_by,omitempty"`
	FileSHA256 string     `json:"file_sha256,omitempty"` // 密文文件完整性哈希（0013 迁移；空 = 历史数据跳过校验）
}

// TechCheckResult 技术核查结果（tech_check_results 表；自动判定仅为草稿）
type TechCheckResult struct {
	ID             int64      `json:"id"`
	ProjectID      int64      `json:"project_id"`
	CheckType      string     `json:"check_type"`
	SourceType     string     `json:"source_type"`
	FileName       string     `json:"file_name"`
	FileHash       string     `json:"file_hash,omitempty"`
	RuleSetNames   string     `json:"rule_set_names,omitempty"`
	RuleSetVersion string     `json:"rule_set_version,omitempty"`
	Summary        string     `json:"summary,omitempty"`
	ItemVerdicts   string     `json:"item_verdicts,omitempty"`
	Findings       string     `json:"findings,omitempty"`
	FileError      string     `json:"file_error,omitempty"`
	ReviewStatus   string     `json:"review_status"` // pending_review | confirmed | rejected
	ReviewedBy     int64      `json:"reviewed_by,omitempty"`
	ReviewedAt     *time.Time `json:"reviewed_at,omitempty"`
	CreatedBy      int64      `json:"created_by,omitempty"`
	CreatedAt      *time.Time `json:"created_at,omitempty"`
}

// ---------------------------------------------------------------------------
// 证据交换契约（DSRA-FEAS-2026-001 附录 B；F1 证据导入的数据面）
// ---------------------------------------------------------------------------

// EvidenceProducer 证据生产者信息
type EvidenceProducer struct {
	Product         string `json:"product"`
	Version         string `json:"version"`
	RulePackVersion string `json:"rule_pack_version"`
}

// EvidenceAuthorization 授权信息
type EvidenceAuthorization struct {
	ScopeRef   string `json:"scope_ref"`
	ConfirmedBy string `json:"confirmed_by"`
}

// EvidenceAsset 检测资产
type EvidenceAsset struct {
	IP            string                `json:"ip"`
	Services      []EvidenceAssetService `json:"services,omitempty"`
	FirstSeenTask string                `json:"first_seen_task,omitempty"`
}

// EvidenceAssetService 资产服务
type EvidenceAssetService struct {
	Port int    `json:"port"`
	Type string `json:"type"`
}

// EvidenceFinding 检测发现（verdict 与 DSRA 层次 A 判定五态对齐）
type EvidenceFinding struct {
	FindingID       string   `json:"finding_id"`
	Category        string   `json:"category"` // sensitive_storage | asset | weak_password | vulnerability | config_baseline | tls
	RuleID          string   `json:"rule_id"`
	ItemCode        string   `json:"item_code"`
	Target          *EvidenceTarget `json:"target,omitempty"`
	Verdict         string   `json:"verdict"` // pass | partial | fail | not_found | error
	SeverityHint    string   `json:"severity_hint,omitempty"`
	EvidenceSummary string   `json:"evidence_summary,omitempty"`
	Occurrences     int      `json:"occurrences,omitempty"`
	Samples         []string `json:"samples,omitempty"`
	RawRef          string   `json:"raw_ref,omitempty"`
}

// EvidenceTarget 检测目标
type EvidenceTarget struct {
	Host  string `json:"host,omitempty"`
	Port  int    `json:"port,omitempty"`
	DB    string `json:"db,omitempty"`
	Table string `json:"table,omitempty"`
}

// EvidenceBundle 证据交换包（schema_version 必填，导入器按版本兼容解析）
type EvidenceBundle struct {
	SchemaVersion string                 `json:"schema_version"`
	Producer      EvidenceProducer       `json:"producer"`
	GeneratedAt   string                 `json:"generated_at"`
	Authorization EvidenceAuthorization  `json:"authorization"`
	Assets        []EvidenceAsset        `json:"assets,omitempty"`
	Findings      []EvidenceFinding      `json:"findings,omitempty"`
}
