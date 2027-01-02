package repositories

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"dsra-go/models"
)

// ProjectRepo 评估项目仓储。
type ProjectRepo struct{ db *sql.DB }

// NewProjectRepo 构造。
func NewProjectRepo(db *sql.DB) *ProjectRepo { return &ProjectRepo{db: db} }

// ErrProjectNotFound 未找到项目。
var ErrProjectNotFound = errors.New("project not found")

// projectCols 日期列 CAST 剥离 decltype：修复驱动对 DATE/TIMESTAMP 声明列
// 无条件 parseTime 导致 string 字段回读为 T/Z 形态（P1）。
const projectCols = `id, name, organization, organization_code, address, contact_person,
	contact_phone, data_security_officer, personal_info_officer, organization_type,
	industry, operating_region, foreign_capital,
	CAST(assessment_start_date AS TEXT) AS assessment_start_date,
	CAST(assessment_end_date AS TEXT) AS assessment_end_date,
	assessment_scope, assessment_type, involves_important_data, involves_core_data,
	involves_personal_info, data_exit, is_cii, created_by, created_at, updated_at, status`

func scanProject(row interface{ Scan(...any) error }) (*models.Project, error) {
	p := &models.Project{}
	// 可空列统一用 Null 类型扫描（对齐“NULL 不得落入非空 string”约束，
	// 此问题在 Python 版报告模块同样出现过并已修复）
	var orgCode, addr, contact, phone, dso, pio, orgType, industry, region sql.NullString
	var startDate, endDate, scope, atype, status sql.NullString
	var foreign sql.NullBool
	var imp, coreFlag, pii, dataExit, isCII, createdBy sql.NullInt64
	var createdAt, updatedAt sql.NullTime
	if err := row.Scan(&p.ID, &p.Name, &p.Organization, &orgCode, &addr, &contact,
		&phone, &dso, &pio, &orgType, &industry, &region, &foreign,
		&startDate, &endDate, &scope, &atype,
		&imp, &coreFlag, &pii, &dataExit, &isCII, &createdBy, &createdAt, &updatedAt, &status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrProjectNotFound
		}
		return nil, err
	}
	p.OrganizationCode, p.Address = orgCode.String, addr.String
	p.ContactPerson, p.ContactPhone = contact.String, phone.String
	p.DataSecurityOfficer, p.PersonalInfoOfficer = dso.String, pio.String
	p.OrganizationType, p.Industry, p.OperatingRegion = orgType.String, industry.String, region.String
	p.AssessmentStartDate, p.AssessmentEndDate, p.AssessmentScope = startDate.String, endDate.String, scope.String
	p.AssessmentType, p.Status = atype.String, status.String
	p.ForeignCapital = foreign.Valid && foreign.Bool
	p.InvolvesImportantData = imp.Valid && imp.Int64 != 0
	p.InvolvesCoreData = coreFlag.Valid && coreFlag.Int64 != 0
	p.IsCII = isCII.Valid && isCII.Int64 != 0
	p.InvolvesPersonalInfo = pii.Valid && pii.Int64 != 0
	p.DataExit = dataExit.Valid && dataExit.Int64 != 0
	if createdBy.Valid {
		p.CreatedBy = createdBy.Int64
	}
	if createdAt.Valid {
		p.CreatedAt = &createdAt.Time
	}
	if updatedAt.Valid {
		p.UpdatedAt = &updatedAt.Time
	}
	return p, nil
}

// Create 创建项目（最小必填集）。
func (r *ProjectRepo) Create(name, organization string, createdBy int64) (int64, error) {
	res, err := r.db.Exec(
		"INSERT INTO projects (name, organization, created_by) VALUES (?, ?, ?)",
		name, organization, createdBy)
	if err != nil {
		return 0, fmt.Errorf("insert project: %w", err)
	}
	return res.LastInsertId()
}

// GetByID 按 ID 查询。
func (r *ProjectRepo) GetByID(id int64) (*models.Project, error) {
	return scanProject(r.db.QueryRow(
		"SELECT "+projectCols+" FROM projects WHERE id = ?", id))
}

// ListActive 列出未删除项目（对齐 Python 报告页查询：status != 'deleted'）。
func (r *ProjectRepo) ListActive() ([]*models.Project, error) {
	rows, err := r.db.Query(
		"SELECT " + projectCols + " FROM projects WHERE status != 'deleted' ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.Project{}
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdateStatus 更新项目状态。
// UpdateBasicInfo 更新评估主体信息（对齐 Python basic_info_widget 全字段）。
func (r *ProjectRepo) UpdateBasicInfo(p *models.Project) error {
	_, err := r.db.Exec(`UPDATE projects SET
		name = ?, organization = ?, organization_code = ?, address = ?,
		contact_person = ?, contact_phone = ?, data_security_officer = ?,
		personal_info_officer = ?, organization_type = ?, industry = ?,
		operating_region = ?, foreign_capital = ?, assessment_start_date = ?,
		assessment_end_date = ?, assessment_scope = ?, assessment_type = ?,
		involves_important_data = ?, involves_core_data = ?,
		involves_personal_info = ?, data_exit = ?, is_cii = ?,
		updated_at = CURRENT_TIMESTAMP
		WHERE id = ?`,
		p.Name, p.Organization, p.OrganizationCode, p.Address,
		p.ContactPerson, p.ContactPhone, p.DataSecurityOfficer,
		p.PersonalInfoOfficer, p.OrganizationType, p.Industry,
		p.OperatingRegion, p.ForeignCapital, p.AssessmentStartDate,
		p.AssessmentEndDate, p.AssessmentScope, p.AssessmentType,
		p.InvolvesImportantData, p.InvolvesCoreData,
		p.InvolvesPersonalInfo, p.DataExit, p.IsCII, p.ID)
	if err != nil {
		return fmt.Errorf("update project basic info: %w", err)
	}
	return nil
}

func (r *ProjectRepo) UpdateStatus(id int64, status string) error {
	_, err := r.db.Exec(
		"UPDATE projects SET status = ?, updated_at = ? WHERE id = ?",
		status, time.Now().UTC(), id)
	return err
}

// SoftDelete 软删除（对齐 Python delete_project 语义）。
func (r *ProjectRepo) SoftDelete(id int64) error { return r.UpdateStatus(id, "deleted") }
