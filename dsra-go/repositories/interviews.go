package repositories

import (
	"path/filepath"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"dsra-go/models"
)

// InterviewRepo 调研访谈域仓储：题库导入与结果读写（含子问题支持）。
type InterviewRepo struct{ db *sql.DB }

// NewInterviewRepo 构造。
func NewInterviewRepo(db *sql.DB) *InterviewRepo { return &InterviewRepo{db: db} }

// itemJSON 对应题库文件 interview_items_from_markdown.json 的七字段。
type itemJSON struct {
	ID            string `json:"ID"`
	MajorCategory string `json:"评估大项"`
	SubCategory   string `json:"评估分项"`
	Content       string `json:"评估内容"`
	AssessmentObj string `json:"评估对象"`
	RiskDesc      string `json:"评价指标风险说明"`
	Solution      string `json:"解决建议"`
}

// ImportItemsJSON 从题库 JSON 文件导入评估项（幂等：按 item_code UPSERT）。
func (r *InterviewRepo) ImportItemsJSON(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("read items json: %w", err)
	}
	var items []itemJSON
	if err := json.Unmarshal(data, &items); err != nil {
		return 0, fmt.Errorf("parse items json: %w", err)
	}
	return r.upsertItems(items)
}

// upsertItems 按 item_code 幂等 UPSERT（同码替换内容，新码追加；单事务）。
func (r *InterviewRepo) upsertItems(items []itemJSON) (int, error) {
	tx, err := r.db.Begin()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, it := range items {
		if strings.TrimSpace(it.ID) == "" {
			continue
		}
		_, err := tx.Exec(`INSERT INTO interview_items
			(item_code, major_category, sub_category, content, assessment_object, risk_description, solution)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(item_code) DO UPDATE SET
				major_category=excluded.major_category,
				sub_category=excluded.sub_category,
				content=excluded.content,
				assessment_object=excluded.assessment_object,
				risk_description=excluded.risk_description,
				solution=excluded.solution`,
			it.ID, it.MajorCategory, it.SubCategory, it.Content,
			it.AssessmentObj, it.RiskDesc, it.Solution)
		if err != nil {
			_ = tx.Rollback()
			return 0, fmt.Errorf("upsert item %s: %w", it.ID, err)
		}
		n++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// ListItems 列出评估项（可按大类筛选）。
func (r *InterviewRepo) ListItems(majorCategory string) ([]*models.InterviewItem, error) {
	q := "SELECT id, item_code, major_category, sub_category, content, assessment_object, risk_description, solution FROM interview_items"
	var args []any
	if majorCategory != "" {
		q += " WHERE major_category = ?"
		args = append(args, majorCategory)
	}
	q += " ORDER BY item_code"
	rows, err := r.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.InterviewItem{}
	for rows.Next() {
		it := &models.InterviewItem{}
		if err := rows.Scan(&it.ID, &it.ItemCode, &it.MajorCategory, &it.SubCategory,
			&it.Content, &it.AssessmentObject, &it.RiskDescription, &it.Solution); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// GetItemIDByCode 按 item_code 查 ID。
func (r *InterviewRepo) GetItemIDByCode(code string) (int64, error) {
	var id int64
	err := r.db.QueryRow(
		"SELECT id FROM interview_items WHERE item_code = ?", code).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, fmt.Errorf("interview item %s not found", code)
	}
	return id, err
}

// SaveResultsBatch 批量保存访谈结果（支持子问题：同一 item_id 不同 sub_index）。
func (r *InterviewRepo) SaveResultsBatch(projectID int64, results []models.InterviewResult) error {
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	for _, res := range results {
		itemID := res.ItemID
		if itemID == 0 && res.ItemCode != "" {
			if err := tx.QueryRow(
				"SELECT id FROM interview_items WHERE item_code = ?", res.ItemCode,
			).Scan(&itemID); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("lookup item %s: %w", res.ItemCode, err)
			}
		}
		var createdBy, updatedBy any
		if res.CreatedBy > 0 {
			createdBy = res.CreatedBy
		}
		if res.UpdatedBy > 0 {
			updatedBy = res.UpdatedBy
		}
		subIdx := res.SubIndex
		res.TargetType = NormalizeTargetType(res.TargetType)
		_, err := tx.Exec(`INSERT INTO interview_results
			(project_id, item_id, sub_index, target_type, result, risk_level, notes, created_by, updated_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(project_id, item_id, sub_index) DO UPDATE SET
				target_type=excluded.target_type,
				result=excluded.result,
				risk_level=excluded.risk_level,
				notes=excluded.notes,
				updated_by=excluded.updated_by,
				updated_at=CURRENT_TIMESTAMP`,
			projectID, itemID, subIdx, res.TargetType, res.Result, res.RiskLevel, res.Notes,
			createdBy, updatedBy)
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("save result item %d sub %d: %w", itemID, subIdx, err)
		}
	}
	return tx.Commit()
}

// ListResults 列出项目访谈结果（含子问题）。
func (r *InterviewRepo) ListResults(projectID int64) ([]*models.InterviewResult, error) {
	rows, err := r.db.Query(`SELECT id, project_id, item_id, sub_index, target_type, result,
		risk_level, notes, created_by, updated_by, created_at, updated_at
		FROM interview_results WHERE project_id = ? ORDER BY item_id, sub_index`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.InterviewResult{}
	for rows.Next() {
		res := &models.InterviewResult{}
		var targetType, riskLevel, notes sql.NullString
		var createdBy, updatedBy sql.NullInt64
		if err := rows.Scan(&res.ID, &res.ProjectID, &res.ItemID, &res.SubIndex, &targetType,
			&res.Result, &riskLevel, &notes, &createdBy, &updatedBy,
			&res.CreatedAt, &res.UpdatedAt); err != nil {
			return nil, err
		}
		res.TargetType = targetType.String
		res.RiskLevel = riskLevel.String
		res.Notes = notes.String
		if createdBy.Valid {
			res.CreatedBy = createdBy.Int64
		}
		if updatedBy.Valid {
			res.UpdatedBy = updatedBy.Int64
		}
		out = append(out, res)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// WP6：题库多标准可插拔（AC-016/017）
// ---------------------------------------------------------------------------

// QuestionBankMeta 题库包 manifest。
type QuestionBankMeta struct {
	ItemCount int `json:"item_count,omitempty"`
	StdID     string `json:"std_id"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	UpdatedAt string `json:"updated_at"`
	Source    string `json:"source"`
}

// LoadQuestionBank 加载项目绑定的题库（questionbank_id 为空回退默认 gbt45577_2025 并沿用内置题库）。
// 当前实现：单题库源（内置 169 项）；多题库以 data/questionbanks/<std_id>.json 覆盖加载。
func (r *InterviewRepo) LoadQuestionBank(projectID int64) (string, []*models.InterviewItem, error) {
	stdID := "gbt45577_2025"
	_ = r.db.QueryRow("SELECT COALESCE(questionbank_id,'gbt45577_2025') FROM projects WHERE id = ?",
		projectID).Scan(&stdID)
	items, err := r.ListItems("")
	if err != nil {
		return stdID, nil, err
	}
	return stdID, items, nil
}

// ImportQuestionBank 导入题库包 JSON（AC-017：校验清单——ID 唯一、必填列齐全、version 存在；
// 校验失败返回 errors 不落库，INV-4）。
// 修复：原先仅落盘 data/questionbanks/ 无任何消费方，导入不生效；现按 item_code
// UPSERT 进 interview_items（同码替换内容、新码追加），导入立即生效且结果外键闭环。
func (r *InterviewRepo) ImportQuestionBank(path string) (*QuestionBankMeta, []string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var pack struct {
		StdID     string `json:"std_id"`
		Name      string `json:"name"`
		Version   string `json:"version"`
		UpdatedAt string `json:"updated_at"`
		Items     []struct {
			ID            string `json:"ID"`
			MajorCategory string `json:"评估大项"`
			SubCategory   string `json:"评估分项"`
			Content       string `json:"评估内容"`
			AssessmentObj string `json:"评估对象"`
			RiskDesc      string `json:"评价指标风险说明"`
			Solution      string `json:"解决建议"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		return nil, nil, fmt.Errorf("题库包 JSON 解析失败: %w", err)
	}
		var errs []string
	if pack.StdID == "" || pack.Version == "" {
		errs = append(errs, "缺 std_id 或 version")
	}
	seen := map[string]bool{}
	for i, it := range pack.Items {
		if it.ID == "" {
			errs = append(errs, fmt.Sprintf("条目 %d 缺 ID", i))
			continue
		}
		if seen[it.ID] {
			errs = append(errs, fmt.Sprintf("条目 %d ID 重复：%s", i, it.ID))
		}
		seen[it.ID] = true
		if it.MajorCategory == "" || it.Content == "" || it.AssessmentObj == "" ||
			it.RiskDesc == "" || it.Solution == "" {
			errs = append(errs, fmt.Sprintf("条目 %s 必填列不全（评估大项/内容/对象/风险说明/解决建议）", it.ID))
		}
	}
	if len(errs) > 0 {
		return &QuestionBankMeta{StdID: pack.StdID, Name: pack.Name, Version: pack.Version}, errs, nil
	}
	meta := &QuestionBankMeta{StdID: pack.StdID, Name: pack.Name, Version: pack.Version,
		UpdatedAt: pack.UpdatedAt, Source: path}
	// 立即生效：条目按 item_code UPSERT 进 interview_items
	var parsed struct {
		Items []itemJSON `json:"items"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, nil, fmt.Errorf("题库包条目解析失败: %w", err)
	}
	n, err := r.upsertItems(parsed.Items)
	if err != nil {
		return nil, nil, err
	}
	meta.ItemCount = n
	// 落盘 data/questionbanks/<std_id>.json（离线可替换的包源记录）
	// AUD-P2-04：std_id 来自导入 JSON 内容——白名单校验后再拼路径，
	// 防 `..\\..` 写任意 .json（规则包投毒面）。
	stdID := pack.StdID
	if !validStdID(stdID) {
		return nil, nil, fmt.Errorf("std_id 非法（仅限字母/数字/下划线/短横线，≤64 字符）：%q", stdID)
	}
	if err := os.MkdirAll(filepath.Join("data", "questionbanks"), 0o755); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(filepath.Join("data", "questionbanks", stdID+".json"), raw, 0o644); err != nil {
		return nil, nil, err
	}
	return meta, nil, nil
}

// validStdID 题库包标识白名单（AUD-P2-04：std_id 直接参与拼路径）。
func validStdID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// ListResultsJSON 返回项目访谈结果的原始 JSON（诊断/断言用；空结果必为 "[]"）。
func (r *InterviewRepo) ListResultsJSON(projectID int64) (string, string, error) {
	results, err := r.ListResults(projectID)
	if err != nil {
		return "", "", err
	}
	data, err := json.Marshal(results)
	if err != nil {
		return "", "", err
	}
	return string(data), "", nil
}
