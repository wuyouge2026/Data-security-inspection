package repositories

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"dsra-go/models"
)

// utcTextToLocalTime 将 UTC 墙钟串（CURRENT_TIMESTAMP 落库形态）转换为本地墙钟串。
// 非 UTC 形态原样返回（兼容 Python 库历史数据）。
func utcTextToLocalTime(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04:05", s, time.UTC); err == nil {
		return t.Local().Format("2006-01-02 15:04:05")
	}
	return s
}

// SurveyRepo 调研数据仓储（业务系统/分类分级/处理活动/安全措施/安全事件）。
type SurveyRepo struct{ db *sql.DB }

// NewSurveyRepo 构造。
func NewSurveyRepo(db *sql.DB) *SurveyRepo { return &SurveyRepo{db: db} }

// ErrSurveyNotFound 查询无结果（不作为错误路径使用，仅哨兵）。
var ErrSurveyNotFound = errors.New("survey record not found")

func (r *SurveyRepo) ListBusinessSystems(projectID int64) ([]*models.BusinessSystem, error) {
	rows, err := r.db.Query(`SELECT id, project_id, name, description, data_types, user_scale,
		topology_image_path, created_at FROM business_systems WHERE project_id = ? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.BusinessSystem{}
	for rows.Next() {
		m := &models.BusinessSystem{}
		var desc, types, scale, topo sql.NullString
		if err := rows.Scan(&m.ID, &m.ProjectID, &m.Name, &desc, &types, &scale, &topo, &m.CreatedAt); err != nil {
			return nil, err
		}
		m.Description, m.DataTypes, m.UserScale, m.TopologyImagePath = desc.String, types.String, scale.String, topo.String
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *SurveyRepo) ListDataClassification(projectID int64) ([]*models.DataClassification, error) {
	rows, err := r.db.Query(`SELECT id, project_id, data_name, data_category, data_level,
		data_volume, storage_location, created_at FROM data_classification WHERE project_id = ? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.DataClassification{}
	for rows.Next() {
		m := &models.DataClassification{}
		var cat, level, vol, loc sql.NullString
		if err := rows.Scan(&m.ID, &m.ProjectID, &m.DataName, &cat, &level, &vol, &loc, &m.CreatedAt); err != nil {
			return nil, err
		}
		m.DataCategory, m.DataLevel, m.DataVolume, m.StorageLocation = cat.String, level.String, vol.String, loc.String
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *SurveyRepo) ListDataActivities(projectID int64) ([]*models.DataActivity, error) {
	rows, err := r.db.Query(`SELECT id, project_id, activity_type, activity_description, data_subject,
		data_content, processing_purpose, legal_basis, security_measures, created_at
		FROM data_activities WHERE project_id = ? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.DataActivity{}
	for rows.Next() {
		m := &models.DataActivity{}
		var desc, subject, content, purpose, legal, measures sql.NullString
		if err := rows.Scan(&m.ID, &m.ProjectID, &m.ActivityType, &desc, &subject, &content,
			&purpose, &legal, &measures, &m.CreatedAt); err != nil {
			return nil, err
		}
		m.ActivityDescription, m.DataSubject, m.DataContent = desc.String, subject.String, content.String
		m.ProcessingPurpose, m.LegalBasis, m.SecurityMeasures = purpose.String, legal.String, measures.String
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *SurveyRepo) ListSecurityMeasures(projectID int64) ([]*models.SecurityMeasure, error) {
	rows, err := r.db.Query(`SELECT id, project_id, measure_type, measure_name, implementation_status,
		description, CAST(evaluation_date AS TEXT) AS evaluation_date
		FROM security_measures WHERE project_id = ? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.SecurityMeasure{}
	for rows.Next() {
		m := &models.SecurityMeasure{}
		var status, desc, edate sql.NullString
		if err := rows.Scan(&m.ID, &m.ProjectID, &m.MeasureType, &m.MeasureName, &status, &desc, &edate); err != nil {
			return nil, err
		}
		m.ImplementationStatus, m.Description, m.EvaluationDate = status.String, desc.String, edate.String
		out = append(out, m)
	}
	return out, rows.Err()
}

// InsertDataAssetStructured 追加一条结构化资产台账记录（证据导入资产填充用）。
func (r *SurveyRepo) InsertDataAssetStructured(projectID int64, appSystem, databaseName, tableName, fieldDescription string) (int64, error) {
	res, err := r.db.Exec(`INSERT INTO data_asset_structured
		(project_id, app_system, database_name, table_name, field_description)
		VALUES (?, ?, ?, ?, ?)`, projectID, appSystem, databaseName, tableName, fieldDescription)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (r *SurveyRepo) ListSecurityIncidents(projectID int64) ([]*models.SecurityIncident, error) {
	rows, err := r.db.Query(`SELECT id, project_id, incident_name, CAST(incident_date AS TEXT) AS incident_date,
		incident_content, incident_result, handling_measures
		FROM security_incidents WHERE project_id = ? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.SecurityIncident{}
	for rows.Next() {
		m := &models.SecurityIncident{}
		var date, content, result, measures sql.NullString
		if err := rows.Scan(&m.ID, &m.ProjectID, &m.IncidentName, &date, &content, &result, &measures); err != nil {
			return nil, err
		}
		m.IncidentDate, m.IncidentContent, m.IncidentResult, m.HandlingMeasures =
			date.String, content.String, result.String, measures.String
		out = append(out, m)
	}
	return out, rows.Err()
}

// HistoryRepo 报告历史仓储（report_history 表）。
type HistoryRepo struct{ db *sql.DB }

// NewHistoryRepo 构造。
func NewHistoryRepo(db *sql.DB) *HistoryRepo { return &HistoryRepo{db: db} }

// SaveReportHistory 登记报告生成记录。
func (r *HistoryRepo) SaveReportHistory(projectID int64, version, path string, generatedBy int64) (int64, error) {
	res, err := r.db.Exec(`INSERT INTO report_history
		(project_id, report_version, report_path, generated_by) VALUES (?, ?, ?, ?)`,
		projectID, version, path, generatedBy)
	if err != nil {
		return 0, fmt.Errorf("insert report history: %w", err)
	}
	return res.LastInsertId()
}

// ReportHistoryRecord 报告历史记录。
type ReportHistoryRecord struct {
	ID          int64  `json:"id"`
	ProjectID   int64  `json:"project_id"`
	Version     string `json:"version"`
	Path        string `json:"path"`
	GeneratedBy int64  `json:"generated_by"`
	GeneratedAt string `json:"generated_at"`
}

// ListReportHistory 项目报告历史。
// generated_at（TIMESTAMP，CURRENT_TIMESTAMP 为 UTC）CAST 剥离 decltype 后
// 由后端转为本地墙钟串：修复前端按本地显示导致早 8 小时（P2）。
func (r *HistoryRepo) ListReportHistory(projectID int64) ([]ReportHistoryRecord, error) {
	rows, err := r.db.Query(`SELECT id, project_id, report_version, report_path, generated_by,
		CAST(generated_at AS TEXT) AS generated_at
		FROM report_history WHERE project_id = ? ORDER BY id DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReportHistoryRecord{}
	for rows.Next() {
		var rec ReportHistoryRecord
		var at sql.NullString
		var by sql.NullInt64
		if err := rows.Scan(&rec.ID, &rec.ProjectID, &rec.Version, &rec.Path, &by, &at); err != nil {
			return nil, err
		}
		if by.Valid {
			rec.GeneratedBy = by.Int64
		}
		if at.Valid {
			rec.GeneratedAt = utcTextToLocalTime(at.String)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// CountReportHistory 项目报告份数（版本号推导）。
func (r *HistoryRepo) CountReportHistory(projectID int64) (int, error) {
	var n int
	err := r.db.QueryRow(
		"SELECT COUNT(*) FROM report_history WHERE project_id = ?", projectID).Scan(&n)
	return n, err
}

// CountReportHistoryByExt 按文件扩展名统计报告版次（docx 版次 = 报告版次）。
func (r *HistoryRepo) CountReportHistoryByExt(projectID int64, ext string) (int, error) {
	var n int
	err := r.db.QueryRow(
		"SELECT COUNT(*) FROM report_history WHERE project_id = ? AND report_path LIKE ?",
		projectID, "%"+ext).Scan(&n)
	return n, err
}


// ---------------------------------------------------------------------------
// 调研问卷 CRUD（对齐 Python interview_widget 数据录入；UPSERT 按 ID 有无）
// ---------------------------------------------------------------------------

// SaveBusinessSystem 新增/更新业务系统。
func (r *SurveyRepo) SaveBusinessSystem(m *models.BusinessSystem) (int64, error) {
	if m.ID > 0 {
		_, err := r.db.Exec(`UPDATE business_systems SET name=?, description=?, data_types=?,
			user_scale=?, topology_image_path=? WHERE id=? AND project_id=?`,
			m.Name, m.Description, m.DataTypes, m.UserScale, m.TopologyImagePath, m.ID, m.ProjectID)
		return m.ID, err
	}
	res, err := r.db.Exec(`INSERT INTO business_systems (project_id, name, description, data_types, user_scale)
		VALUES (?, ?, ?, ?, ?)`,
		m.ProjectID, m.Name, m.Description, m.DataTypes, m.UserScale)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// DeleteBusinessSystem 删除业务系统。
func (r *SurveyRepo) DeleteBusinessSystem(projectID, id int64) error {
	_, err := r.db.Exec("DELETE FROM business_systems WHERE id=? AND project_id=?", id, projectID)
	return err
}

// SaveDataClassification 新增/更新分类分级。
func (r *SurveyRepo) SaveDataClassification(m *models.DataClassification) (int64, error) {
	if m.ID > 0 {
		_, err := r.db.Exec(`UPDATE data_classification SET data_name=?, data_category=?, data_level=?,
			data_volume=?, storage_location=? WHERE id=? AND project_id=?`,
			m.DataName, m.DataCategory, m.DataLevel, m.DataVolume, m.StorageLocation, m.ID, m.ProjectID)
		return m.ID, err
	}
	res, err := r.db.Exec(`INSERT INTO data_classification (project_id, data_name, data_category, data_level, data_volume, storage_location)
		VALUES (?, ?, ?, ?, ?, ?)`,
		m.ProjectID, m.DataName, m.DataCategory, m.DataLevel, m.DataVolume, m.StorageLocation)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// DeleteDataClassification 删除分类分级。
func (r *SurveyRepo) DeleteDataClassification(projectID, id int64) error {
	_, err := r.db.Exec("DELETE FROM data_classification WHERE id=? AND project_id=?", id, projectID)
	return err
}

// SaveDataActivity 新增/更新处理活动。
func (r *SurveyRepo) SaveDataActivity(m *models.DataActivity) (int64, error) {
	if m.ID > 0 {
		_, err := r.db.Exec(`UPDATE data_activities SET activity_type=?, activity_description=?, data_subject=?,
			data_content=?, processing_purpose=?, legal_basis=?, security_measures=? WHERE id=? AND project_id=?`,
			m.ActivityType, m.ActivityDescription, m.DataSubject, m.DataContent,
			m.ProcessingPurpose, m.LegalBasis, m.SecurityMeasures, m.ID, m.ProjectID)
		return m.ID, err
	}
	res, err := r.db.Exec(`INSERT INTO data_activities (project_id, activity_type, activity_description, data_subject, data_content, processing_purpose, legal_basis, security_measures)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ProjectID, m.ActivityType, m.ActivityDescription, m.DataSubject, m.DataContent,
		m.ProcessingPurpose, m.LegalBasis, m.SecurityMeasures)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// DeleteDataActivity 删除处理活动。
func (r *SurveyRepo) DeleteDataActivity(projectID, id int64) error {
	_, err := r.db.Exec("DELETE FROM data_activities WHERE id=? AND project_id=?", id, projectID)
	return err
}

// SaveSecurityMeasure 新增/更新防护措施。
func (r *SurveyRepo) SaveSecurityMeasure(m *models.SecurityMeasure) (int64, error) {
	if m.ID > 0 {
		_, err := r.db.Exec(`UPDATE security_measures SET measure_type=?, measure_name=?, implementation_status=?,
			description=?, evaluation_date=? WHERE id=? AND project_id=?`,
			m.MeasureType, m.MeasureName, m.ImplementationStatus, m.Description, m.EvaluationDate, m.ID, m.ProjectID)
		return m.ID, err
	}
	res, err := r.db.Exec(`INSERT INTO security_measures (project_id, measure_type, measure_name, implementation_status, description, evaluation_date)
		VALUES (?, ?, ?, ?, ?, ?)`,
		m.ProjectID, m.MeasureType, m.MeasureName, m.ImplementationStatus, m.Description, m.EvaluationDate)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// DeleteSecurityMeasure 删除防护措施。
func (r *SurveyRepo) DeleteSecurityMeasure(projectID, id int64) error {
	_, err := r.db.Exec("DELETE FROM security_measures WHERE id=? AND project_id=?", id, projectID)
	return err
}

// SaveSecurityIncident 新增/更新安全事件。
func (r *SurveyRepo) SaveSecurityIncident(m *models.SecurityIncident) (int64, error) {
	if m.ID > 0 {
		_, err := r.db.Exec(`UPDATE security_incidents SET incident_name=?, incident_date=?, incident_content=?,
			incident_result=?, handling_measures=? WHERE id=? AND project_id=?`,
			m.IncidentName, m.IncidentDate, m.IncidentContent, m.IncidentResult, m.HandlingMeasures, m.ID, m.ProjectID)
		return m.ID, err
	}
	res, err := r.db.Exec(`INSERT INTO security_incidents (project_id, incident_name, incident_date, incident_content, incident_result, handling_measures)
		VALUES (?, ?, ?, ?, ?, ?)`,
		m.ProjectID, m.IncidentName, m.IncidentDate, m.IncidentContent, m.IncidentResult, m.HandlingMeasures)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// DeleteSecurityIncident 删除安全事件。
func (r *SurveyRepo) DeleteSecurityIncident(projectID, id int64) error {
	_, err := r.db.Exec("DELETE FROM security_incidents WHERE id=? AND project_id=?", id, projectID)
	return err
}

// ExportRecords 按 kind 导出台账记录（map 行，供 CSV 导出）。
func (r *SurveyRepo) ExportRecords(projectID int64, kind string) ([]map[string]any, error) {
	switch kind {
	case "business_system":
		rows, err := r.ListBusinessSystems(projectID)
		if err != nil {
			return nil, err
		}
		out := []map[string]any{}
		for _, m := range rows {
			out = append(out, map[string]any{"name": m.Name, "description": m.Description,
				"data_types": m.DataTypes, "user_scale": m.UserScale})
		}
		return out, nil
	case "data_classification":
		rows, err := r.ListDataClassification(projectID)
		if err != nil {
			return nil, err
		}
		out := []map[string]any{}
		for _, m := range rows {
			out = append(out, map[string]any{"data_name": m.DataName, "data_category": m.DataCategory,
				"data_level": m.DataLevel, "data_volume": m.DataVolume, "storage_location": m.StorageLocation})
		}
		return out, nil
	case "data_activity":
		rows, err := r.ListDataActivities(projectID)
		if err != nil {
			return nil, err
		}
		out := []map[string]any{}
		for _, m := range rows {
			out = append(out, map[string]any{"activity_type": m.ActivityType,
				"activity_description": m.ActivityDescription, "data_subject": m.DataSubject,
				"data_content": m.DataContent, "processing_purpose": m.ProcessingPurpose,
				"legal_basis": m.LegalBasis, "security_measures": m.SecurityMeasures})
		}
		return out, nil
	case "security_measure":
		rows, err := r.ListSecurityMeasures(projectID)
		if err != nil {
			return nil, err
		}
		out := []map[string]any{}
		for _, m := range rows {
			out = append(out, map[string]any{"measure_type": m.MeasureType, "measure_name": m.MeasureName,
				"implementation_status": m.ImplementationStatus, "description": m.Description,
				"evaluation_date": m.EvaluationDate})
		}
		return out, nil
	case "security_incident":
		rows, err := r.ListSecurityIncidents(projectID)
		if err != nil {
			return nil, err
		}
		out := []map[string]any{}
		for _, m := range rows {
			out = append(out, map[string]any{"incident_name": m.IncidentName, "incident_date": m.IncidentDate,
				"incident_content": m.IncidentContent, "incident_result": m.IncidentResult,
				"handling_measures": m.HandlingMeasures})
		}
		return out, nil
	}
	return nil, fmt.Errorf("未知调研类型：%s", kind)
}
