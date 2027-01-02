package repositories

import (
	"database/sql"
	"errors"
	"fmt"
)

// EvidenceImportRepo 证据导入仓储（F1：evidence_imports / evidence_findings 表）。
type EvidenceImportRepo struct{ db *sql.DB }

// NewEvidenceImportRepo 构造。
func NewEvidenceImportRepo(db *sql.DB) *EvidenceImportRepo {
	return &EvidenceImportRepo{db: db}
}

// ErrEvidenceFindingNotFound finding 不存在哨兵。
var ErrEvidenceFindingNotFound = errors.New("evidence finding not found")

// CreateImport 登记导入批次。
func (r *EvidenceImportRepo) CreateImport(projectID int64, sourceName, schemaVersion,
	product, prodVersion, generatedAt, assetsJSON, rawPath string, importedBy int64) (int64, error) {
	res, err := r.db.Exec(`INSERT INTO evidence_imports
		(project_id, source_name, schema_version, producer_product, producer_version,
		 generated_at, assets_json, raw_file_path, imported_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		projectID, sourceName, schemaVersion, product, prodVersion,
		generatedAt, assetsJSON, rawPath, importedBy)
	if err != nil {
		return 0, fmt.Errorf("insert evidence import: %w", err)
	}
	return res.LastInsertId()
}

// SetImportRawPath 回填加密留存文件路径。
func (r *EvidenceImportRepo) SetImportRawPath(id int64, rawPath string) error {
	_, err := r.db.Exec(
		"UPDATE evidence_imports SET raw_file_path = ? WHERE id = ?", rawPath, id)
	return err
}

// SetImportAssetsJSON 留存批次资产清单 JSON。
func (r *EvidenceImportRepo) SetImportAssetsJSON(id int64, assetsJSON string) error {
	_, err := r.db.Exec(
		"UPDATE evidence_imports SET assets_json = ? WHERE id = ?", assetsJSON, id)
	return err
}

// GetImportAssetsJSON 读取批次资产清单 JSON。
func (r *EvidenceImportRepo) GetImportAssetsJSON(id int64) (string, int64, error) {
	var assets string
	var pid int64
	err := r.db.QueryRow(
		"SELECT assets_json, project_id FROM evidence_imports WHERE id = ?", id).
		Scan(&assets, &pid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, fmt.Errorf("evidence import %d not found", id)
	}
	return assets, pid, err
}

// ImportRow 导入批次记录。
type ImportRow struct {
	ID          int64
	ProjectID   int64
	SourceName  string
	SchemaVer   string
	Producer    string
	GeneratedAt string
	Findings    int
	Pending     int
	Confirmed   int
	Rejected    int
	ImportedAt  string
}

// ListImports 项目导入批次列表（含逐状态计数）。
func (r *EvidenceImportRepo) ListImports(projectID int64) ([]ImportRow, error) {
	rows, err := r.db.Query(`SELECT i.id, i.project_id, i.source_name, i.schema_version,
		COALESCE(i.producer_product,''), COALESCE(i.generated_at,''),
		(SELECT COUNT(*) FROM evidence_findings f WHERE f.import_id = i.id),
		(SELECT COUNT(*) FROM evidence_findings f WHERE f.import_id = i.id AND f.review_status='pending'),
		(SELECT COUNT(*) FROM evidence_findings f WHERE f.import_id = i.id AND f.review_status='confirmed'),
		(SELECT COUNT(*) FROM evidence_findings f WHERE f.import_id = i.id AND f.review_status='rejected'),
		i.imported_at
		FROM evidence_imports i WHERE i.project_id = ? ORDER BY i.id DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ImportRow{}
	for rows.Next() {
		var rec ImportRow
		var at sql.NullString
		if err := rows.Scan(&rec.ID, &rec.ProjectID, &rec.SourceName, &rec.SchemaVer,
			&rec.Producer, &rec.GeneratedAt, &rec.Findings, &rec.Pending,
			&rec.Confirmed, &rec.Rejected, &at); err != nil {
			return nil, err
		}
		if at.Valid {
			rec.ImportedAt = at.String
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// FindingRow 证据 finding 记录。
type FindingRow struct {
	ID           int64
	ImportID     int64
	ProjectID    int64
	RuleID       string
	Category     string
	ItemCode     string
	Verdict      string
	SeverityHint string
	SummaryText  string
	DetailText   string
	TargetJSON   string
	RawRef       string
	ReviewStatus string
	ReviewedBy   int64
	RiskID       int64
}

const findingCols = `id, import_id, project_id, rule_id, COALESCE(category,''),
	COALESCE(item_code,''), verdict, COALESCE(severity_hint,''), COALESCE(summary_text,''),
	COALESCE(detail_text,''), COALESCE(target_json,''), COALESCE(raw_ref,''),
	review_status, COALESCE(reviewed_by,0), COALESCE(risk_id,0)`

func scanFinding(row interface{ Scan(...any) error }) (FindingRow, error) {
	f := FindingRow{}
	err := row.Scan(&f.ID, &f.ImportID, &f.ProjectID, &f.RuleID, &f.Category, &f.ItemCode,
		&f.Verdict, &f.SeverityHint, &f.SummaryText, &f.DetailText, &f.TargetJSON,
		&f.RawRef, &f.ReviewStatus, &f.ReviewedBy, &f.RiskID)
	if errors.Is(err, sql.ErrNoRows) {
		return f, ErrEvidenceFindingNotFound
	}
	return f, err
}

// InsertFinding 写入单条 finding 草稿。
func (r *EvidenceImportRepo) InsertFinding(f *FindingRow) (int64, error) {
	res, err := r.db.Exec(`INSERT INTO evidence_findings
		(import_id, project_id, rule_id, category, item_code, verdict, severity_hint,
		 summary_text, detail_text, target_json, raw_ref)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ImportID, f.ProjectID, f.RuleID, f.Category, f.ItemCode, f.Verdict,
		f.SeverityHint, f.SummaryText, f.DetailText, f.TargetJSON, f.RawRef)
	if err != nil {
		return 0, fmt.Errorf("insert evidence finding: %w", err)
	}
	return res.LastInsertId()
}

// ListFindings 项目/批次/状态筛选 finding 列表。
func (r *EvidenceImportRepo) ListFindings(projectID, importID int64, status string) ([]FindingRow, error) {
	q := "SELECT " + findingCols + " FROM evidence_findings WHERE project_id = ?"
	var args []any
	args = append(args, projectID)
	if importID > 0 {
		q += " AND import_id = ?"
		args = append(args, importID)
	}
	if status != "" {
		q += " AND review_status = ?"
		args = append(args, status)
	}
	q += " ORDER BY id"
	rows, err := r.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingRow{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// GetFinding 按 ID 查询。
func (r *EvidenceImportRepo) GetFinding(id int64) (FindingRow, error) {
	return scanFinding(r.db.QueryRow(
		"SELECT "+findingCols+" FROM evidence_findings WHERE id = ?", id))
}

// SetFindingReview 复核状态流转（confirmed 时由服务层先建风险并 LinkRisk）。
func (r *EvidenceImportRepo) SetFindingReview(id int64, status string, reviewedBy int64) error {
	switch status {
	case "pending", "confirmed", "rejected":
	default:
		return fmt.Errorf("非法复核状态: %s", status)
	}
	_, err := r.db.Exec(`UPDATE evidence_findings
		SET review_status = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP WHERE id = ?`,
		status, reviewedBy, id)
	return err
}

// LinkRisk 将确认后的 finding 关联到生成的风险记录（溯源锚点）。
// UnlinkRisk 解除 finding 与风险的关联（AUD-P2-10：确认链回滚用）。
func (r *EvidenceImportRepo) UnlinkRisk(findingID int64) error {
	_, err := r.db.Exec("UPDATE evidence_findings SET risk_id = NULL WHERE id = ?", findingID)
	return err
}

// DeleteRisk 删除风险记录（AUD-P2-10：确认链回滚用；新风险无子表数据，可安全物理删除）。
func (r *RiskRepo) DeleteRisk(id int64) error {
	_, err := r.db.Exec("DELETE FROM risks WHERE id = ?", id)
	return err
}

func (r *EvidenceImportRepo) LinkRisk(findingID, riskID int64) error {
	_, err := r.db.Exec(
		"UPDATE evidence_findings SET risk_id = ? WHERE id = ?", riskID, findingID)
	return err
}
