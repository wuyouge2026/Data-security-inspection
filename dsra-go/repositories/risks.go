package repositories

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"dsra-go/models"
)

// RiskRepo 风险识别/分析/处置仓储（risks、risk_analysis、risk_disposal 表）。
type RiskRepo struct{ db *sql.DB }

// NewRiskRepo 构造。
func NewRiskRepo(db *sql.DB) *RiskRepo { return &RiskRepo{db: db} }

// ErrRiskNotFound 未找到风险记录。
var ErrRiskNotFound = errors.New("risk not found")

// CreateRisk 新增风险识别记录。
func (r *RiskRepo) CreateRisk(p *models.Risk) (int64, error) {
	res, err := r.db.Exec(`INSERT INTO risks
		(project_id, risk_dimension, risk_category, risk_description, risk_source,
		 affected_assets, current_measures, risk_type, related_activities, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ProjectID, p.RiskDimension, p.RiskCategory, p.RiskDescription, p.RiskSource,
		p.AffectedAssets, p.CurrentMeasures, p.RiskType, p.RelatedActivities, p.CreatedBy)
	if err != nil {
		return 0, fmt.Errorf("insert risk: %w", err)
	}
	return res.LastInsertId()
}

// riskCols 可空文本列 COALESCE：修复 NULL 扫描进 string 报
// "converting NULL to string is unsupported"（前端 UNHANDLED REJECTION，风险处置页崩溃）。
const riskCols = `id, project_id, risk_dimension, risk_category, risk_description, risk_source,
	COALESCE(affected_assets,'') AS affected_assets,
	COALESCE(current_measures,'') AS current_measures,
	COALESCE(risk_type,'') AS risk_type,
	COALESCE(related_activities,'') AS related_activities,
	created_at, created_by`

func scanRisk(row interface{ Scan(...any) error }) (*models.Risk, error) {
	r := &models.Risk{}
	var createdAt sql.NullTime
	var createdBy sql.NullInt64
	if err := row.Scan(&r.ID, &r.ProjectID, &r.RiskDimension, &r.RiskCategory, &r.RiskDescription,
		&r.RiskSource, &r.AffectedAssets, &r.CurrentMeasures, &r.RiskType, &r.RelatedActivities,
		&createdAt, &createdBy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRiskNotFound
		}
		return nil, err
	}
	if createdAt.Valid {
		r.CreatedAt = &createdAt.Time
	}
	if createdBy.Valid {
		r.CreatedBy = createdBy.Int64
	}
	return r, nil
}

// GetRisk 按 ID 查询。
func (r *RiskRepo) GetRisk(id int64) (*models.Risk, error) {
	return scanRisk(r.db.QueryRow("SELECT "+riskCols+" FROM risks WHERE id = ?", id))
}

// ListRisks 列出项目风险（按维度可选筛选）。
func (r *RiskRepo) ListRisks(projectID int64, dimension string) ([]*models.Risk, error) {
	q := "SELECT " + riskCols + " FROM risks WHERE project_id = ?"
	var args []any
	args = append(args, projectID)
	if dimension != "" {
		q += " AND risk_dimension = ?"
		args = append(args, dimension)
	}
	q += " ORDER BY id"
	rows, err := r.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.Risk{}
	for rows.Next() {
		r2, err := scanRisk(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r2)
	}
	return out, rows.Err()
}

// UpsertAnalysis 保存/更新风险分析（hazard 1-5、likelihood 1-5，等级经 riskengine 计算）。
func (r *RiskRepo) UpsertAnalysis(riskID int64, hazard, likelihood int, score float64,
	level string, analyzedBy int64) error {
	_, err := r.db.Exec(`INSERT INTO risk_analysis
		(risk_id, hazard_level, likelihood, risk_score, risk_level, analyzed_by)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(risk_id) DO UPDATE SET
			hazard_level=excluded.hazard_level,
			likelihood=excluded.likelihood,
			risk_score=excluded.risk_score,
			risk_level=excluded.risk_level,
			analysis_date=CURRENT_TIMESTAMP,
			analyzed_by=excluded.analyzed_by`,
		riskID, hazard, likelihood, score, level, analyzedBy)
	return err
}

// GetAnalysis 查询风险分析。
func (r *RiskRepo) GetAnalysis(riskID int64) (*models.RiskAnalysis, error) {
	a := &models.RiskAnalysis{}
	var analyzedAt sql.NullTime
	var analyzedBy sql.NullInt64
	err := r.db.QueryRow(`SELECT id, risk_id, hazard_level, likelihood, risk_score,
		risk_level, analysis_date, analyzed_by FROM risk_analysis WHERE risk_id = ?`, riskID).
		Scan(&a.ID, &a.RiskID, &a.HazardLevel, &a.Likelihood, &a.RiskScore,
			&a.RiskLevel, &analyzedAt, &analyzedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRiskNotFound
	}
	if err != nil {
		return nil, err
	}
	if analyzedAt.Valid {
		a.AnalysisDate = &analyzedAt.Time
	}
	if analyzedBy.Valid {
		a.AnalyzedBy = analyzedBy.Int64
	}
	return a, nil
}

// ListAnalysis 项目全部分析记录。
func (r *RiskRepo) ListAnalysis(projectID int64) ([]*models.RiskAnalysis, error) {
	rows, err := r.db.Query(`SELECT ra.id, ra.risk_id, ra.hazard_level, ra.likelihood,
		ra.risk_score, ra.risk_level, ra.analysis_date, ra.analyzed_by
		FROM risk_analysis ra JOIN risks r ON r.id = ra.risk_id
		WHERE r.project_id = ? ORDER BY ra.risk_id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.RiskAnalysis{}
	for rows.Next() {
		a := &models.RiskAnalysis{}
		var analyzedAt sql.NullTime
		var analyzedBy sql.NullInt64
		if err := rows.Scan(&a.ID, &a.RiskID, &a.HazardLevel, &a.Likelihood, &a.RiskScore,
			&a.RiskLevel, &analyzedAt, &analyzedBy); err != nil {
			return nil, err
		}
		if analyzedAt.Valid {
			a.AnalysisDate = &analyzedAt.Time
		}
		if analyzedBy.Valid {
			a.AnalyzedBy = analyzedBy.Int64
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpsertDisposal 保存/更新处置建议。
func (r *RiskRepo) UpsertDisposal(p *models.RiskDisposal) error {
	_, err := r.db.Exec(`INSERT INTO risk_disposal
		(risk_id, disposal_measures, priority, responsible_person, deadline,
		 completion_status, completion_date, residual_risk, recheck_level)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(risk_id) DO UPDATE SET
			disposal_measures=excluded.disposal_measures,
			priority=excluded.priority,
			responsible_person=excluded.responsible_person,
			deadline=excluded.deadline,
			completion_status=excluded.completion_status,
			completion_date=excluded.completion_date,
			residual_risk=excluded.residual_risk,
			recheck_level=excluded.recheck_level`,
		p.RiskID, p.DisposalMeasures, p.Priority, p.ResponsiblePerson, p.Deadline,
		p.CompletionStatus, p.CompletionDate, p.ResidualRisk, p.RecheckLevel)
	return err
}

// GetDisposal 查询处置建议。
func (r *RiskRepo) GetDisposal(riskID int64) (*models.RiskDisposal, error) {
	d := &models.RiskDisposal{}
	err := r.db.QueryRow(`SELECT id, risk_id, disposal_measures, priority, responsible_person,
		CAST(deadline AS TEXT) AS deadline, completion_status,
		CAST(completion_date AS TEXT) AS completion_date, residual_risk, recheck_level
		FROM risk_disposal WHERE risk_id = ?`, riskID).
		Scan(&d.ID, &d.RiskID, &d.DisposalMeasures, &d.Priority, &d.ResponsiblePerson,
			&d.Deadline, &d.CompletionStatus, &d.CompletionDate, &d.ResidualRisk, &d.RecheckLevel)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRiskNotFound
	}
	return d, err
}

// TeamRepo 评估团队仓储（assessment_team 表）。
type TeamRepo struct{ db *sql.DB }

// NewTeamRepo 构造。
func NewTeamRepo(db *sql.DB) *TeamRepo { return &TeamRepo{db: db} }

// AddMember 添加团队成员。
func (r *TeamRepo) AddMember(m *models.AssessmentTeamMember) (int64, error) {
	res, err := r.db.Exec(`INSERT INTO assessment_team
		(project_id, name, department, position, role, task_allocation)
		VALUES (?, ?, ?, ?, ?, ?)`,
		m.ProjectID, m.Name, m.Department, m.Position, m.Role, m.TaskAllocation)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListMembers 团队成员列表。
func (r *TeamRepo) ListMembers(projectID int64) ([]*models.AssessmentTeamMember, error) {
	rows, err := r.db.Query(`SELECT id, project_id, name, department, position, role, task_allocation
		FROM assessment_team WHERE project_id = ? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.AssessmentTeamMember{}
	for rows.Next() {
		m := &models.AssessmentTeamMember{}
		if err := rows.Scan(&m.ID, &m.ProjectID, &m.Name, &m.Department, &m.Position,
			&m.Role, &m.TaskAllocation); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteMember 删除成员。
func (r *TeamRepo) DeleteMember(projectID, memberID int64) error {
	_, err := r.db.Exec(
		"DELETE FROM assessment_team WHERE id = ? AND project_id = ?", memberID, projectID)
	return err
}


// InterviewCandidateRow 访谈候选行（SQL 扫描用）。
type InterviewCandidateRow struct {
	Result           string
	MajorCategory    string
	SubCategory      string
	RiskDescription  string
	Content          string
	AssessmentObject string
}

// ListInterviewCandidates 拉取"不符合/部分符合"的访谈候选（JOIN 题库取分类，
// 口径与 Python _generate_risks_from_interview 一致）。
func (r *RiskRepo) ListInterviewCandidates(projectID int64) ([]InterviewCandidateRow, error) {
	rows, err := r.db.Query(`
		SELECT ir.result, COALESCE(ii.major_category,''), COALESCE(ii.sub_category,''),
		       COALESCE(ii.risk_description,''), COALESCE(ii.content,''), COALESCE(ir.target_type,'')
		FROM interview_results ir
		LEFT JOIN interview_items ii ON ii.id = ir.item_id
		WHERE ir.project_id = ? AND ir.result IN ('不符合','部分符合')
		ORDER BY ir.id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InterviewCandidateRow{}
	for rows.Next() {
		var c InterviewCandidateRow
		if err := rows.Scan(&c.Result, &c.MajorCategory, &c.SubCategory,
			&c.RiskDescription, &c.Content, &c.AssessmentObject); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ExistsByNaturalKey 风险三键去重（维度/类别/描述）。
func (r *RiskRepo) ExistsByNaturalKey(projectID int64, dimension, category, description string) (bool, error) {
	var one int
	err := r.db.QueryRow(`SELECT 1 FROM risks
		WHERE project_id = ? AND risk_dimension = ? AND risk_category = ? AND risk_description = ?
		LIMIT 1`, projectID, dimension, category, description).Scan(&one)
	if err != nil {
		if err == sql.ErrNoRows {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// CreateDraftRisk 风险草稿插入（NVD/KEV 转草稿用；risk_source 标注 CVE 编号）。
func (r *RiskRepo) CreateDraftRisk(projectID int64, dimension, category, description, source string, userID int64) (int64, error) {
	res, err := r.db.Exec(`INSERT INTO risks
		(project_id, risk_dimension, risk_category, risk_description, risk_source, created_by)
		VALUES (?, ?, ?, ?, ?, ?)`,
		projectID, dimension, category, description, source, userID)
	if err != nil {
		return 0, fmt.Errorf("create draft risk: %w", err)
	}
	return res.LastInsertId()
}

// ExistsRiskByDescription 描述去重（同维度/类别/描述键）。
func (r *RiskRepo) ExistsRiskByDescription(projectID int64, description string) (bool, error) {
	var one int
	err := r.db.QueryRow("SELECT 1 FROM risks WHERE project_id = ? AND risk_description = ? LIMIT 1",
		projectID, description).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}


// ---- 风险识别统一输入（三源扩展）----

// TechFindingRow 文档查验（层次A 技术核查 confirmed findings）候选行。
type TechFindingRow struct {
	ID        int64  // tech_check_results.id
	CheckType string
	FileName  string
	Summary   string
	Sub       string // findings 数组内下标（0/1/...）
	Verdict   string // pass|partial|fail|not_applicable|not_found|error
	Name      string // 规则名（生成风险描述用）
}

// ListConfirmedTechFindings 已复核确认的技术核查结果逐条展开。
func (r *RiskRepo) ListConfirmedTechFindings(projectID int64) ([]TechFindingRow, error) {
	rows, err := r.db.Query(`SELECT id, COALESCE(check_type,''), COALESCE(file_name,''),
COALESCE(summary,''), COALESCE(findings,'')
FROM tech_check_results
WHERE project_id=? AND review_status='confirmed' AND COALESCE(findings,'')<>''`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TechFindingRow
	for rows.Next() {
		var id int64
		var ct, fn, summary, findingsJSON string
		if err := rows.Scan(&id, &ct, &fn, &summary, &findingsJSON); err != nil {
			return nil, err
		}
		var items []map[string]any
		if jerr := json.Unmarshal([]byte(findingsJSON), &items); jerr != nil || len(items) == 0 {
			continue
		}
		for i := range items {
			verdict := ""
			if v, ok := items[i]["verdict"].(string); ok {
				verdict = strings.ToLower(strings.TrimSpace(v))
			}
			// 过滤：仅 fail/partial/error 生成风险（pass 合规项/not_found 需人工/
			// not_applicable 不适用 不生成——现场核查模式引入后必须过滤，否则
			// 现场核查的全部条目（含合规）都会被误转为风险）
			if verdict != "" && verdict != "fail" && verdict != "partial" && verdict != "error" {
				continue
			}
			name := ""
			if v, ok := items[i]["rule_name"].(string); ok {
				name = v
			}
			out = append(out, TechFindingRow{
				ID: id, CheckType: ct, FileName: fn, Summary: summary, Sub: strconv.Itoa(i),
				Verdict: verdict, Name: name,
			})
		}
	}
	return out, rows.Err()
}

// ListConfirmedEvidenceFindings 安全核查源补漏查询：已确认、未生成风险、非资产类、
// verdict 为 fail/partial/error（与 ReviewFinding 自动生成口径一致）。
func (r *RiskRepo) ListConfirmedEvidenceFindings(projectID int64) ([]FindingRow, error) {
	rows, err := r.db.Query(`SELECT id, import_id, rule_id, category, item_code, verdict,
severity_hint, summary_text, detail_text, target_json, review_status, risk_id
FROM evidence_findings
WHERE project_id=? AND review_status='confirmed' AND risk_id IS NULL
  AND verdict IN ('fail','partial','error') AND COALESCE(category,'')<>'asset'`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingRow
	for rows.Next() {
		var f FindingRow
		var riskID any
		if err := rows.Scan(&f.ID, &f.ImportID, &f.RuleID, &f.Category, &f.ItemCode,
			&f.Verdict, &f.SeverityHint, &f.SummaryText, &f.DetailText, &f.TargetJSON,
			&f.ReviewStatus, &riskID); err != nil {
			return nil, err
		}
		if v, ok := riskID.(int64); ok {
			f.RiskID = v
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// UpdateRiskDescription 更新风险描述（AI 规范化改写应用；其他字段不变）。
func (r *RiskRepo) UpdateRiskDescription(id int64, description string) error {
	res, err := r.db.Exec(`UPDATE risks SET risk_description=? WHERE id=?`, description, id)
	if err != nil {
		return fmt.Errorf("update risk description: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("风险 %d 不存在", id)
	}
	return nil
}

// ExistsByRiskSource 按源标识后缀判重（risk_source 存储为 "<前缀> <tag>"，
// tag 含冒号且子段无歧义，后缀 LIKE 精确到结尾不会误匹配相邻 ID）。
func (r *RiskRepo) ExistsByRiskSource(tag string) (bool, error) {
	var n int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM risks WHERE risk_source LIKE '%' || ?`, tag).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}
