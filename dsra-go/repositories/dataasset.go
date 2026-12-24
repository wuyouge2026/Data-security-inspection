package repositories

// dataasset.go —— 数据资产台账（对齐 Python data_asset_dialog + interview_widget
// 数据资产调研页签：7 张台账表通用 CRUD + CSV 导出数据源）。
//
// 表集合（0001 基线，GB/T 45577 第 3 章数据资产识别口径）：
//	structured        结构化资产（应用系统/库/表/字段/责任者）
//	unstructured      非结构化资产（文件路径/名称/格式/体量/责任者）
//	business_mapping  业务映射（业务分类/条线/活动/信息项/结构化映射）
//	assignment        数据资产赋值（编号/名称/责任者/位置/规模/安全等级/重要程度）
//	processing_scene  处理场景（场景编号/条线/活动/主体/环境/生命周期）
//	flow              数据流向（源/目的/结构/协议/接口/交换类型）
//	security_measures 资产安全措施（措施编号/名称/类型/有效性/整改状态）
//
// 通用实现：表定义驱动（列清单 + UPSERT），返回 map 行（前端 JSON 友好）。

import (
	"database/sql"
	"fmt"
	"strings"
)

// AssetRepo 数据资产台账仓储。
type AssetRepo struct{ db *sql.DB }

// NewAssetRepo 构造。
func NewAssetRepo(db *sql.DB) *AssetRepo { return &AssetRepo{db: db} }

// assetTable 台账表定义。
type assetTable struct {
	name string
	cols []string // 业务列（不含 id/project_id/created_at/updated_at）
}

// assetTables 七张台账表（列顺序与 0001 基线一致）。
var assetTables = map[string]assetTable{
	"structured": {"data_asset_structured", []string{
		"app_system", "database_name", "table_name", "field_name",
		"field_description", "data_volume", "data_owner", "data_user", "data_manager"}},
	"unstructured": {"data_asset_unstructured", []string{
		"file_path", "file_name", "file_description", "file_format",
		"file_volume", "file_owner", "file_user", "file_manager"}},
	"business_mapping": {"data_asset_business_mapping", []string{
		"business_category", "business_line", "business_activity", "business_info_name",
		"structured_mapping", "unstructured_mapping", "data_item_description"}},
	"assignment": {"data_asset_assignment", []string{
		"data_code", "data_name", "data_owner", "location",
		"data_scale_count", "data_scale_capacity", "security_level", "importance_level"}},
	"processing_scene": {"data_asset_processing_scene", []string{
		"scene_code", "business_line", "business_activity", "subject", "environment",
		"data_processing_activity", "business_flow_description", "business_info_name",
		"dataset_description", "involved_systems", "lifecycle_description"}},
	"flow": {"data_asset_flow", []string{
		"scene_code", "business_info_name", "dataset_description", "data_source",
		"data_destination", "data_structure", "exchange_protocol",
		"exchange_interface", "exchange_type"}},
	"security_measures": {"data_asset_security_measures", []string{
		"measure_code", "measure_name", "measure_description", "related_scene",
		"measure_type", "measure_effectiveness", "evaluation_status", "rectification_status"}},
}

// GetAssetTableDef 表定义查询（校验 kind）。
func GetAssetTableDef(kind string) (assetTable, error) {
	t, ok := assetTables[kind]
	if !ok {
		return assetTable{}, fmt.Errorf("未知数据资产台账类型：%s", kind)
	}
	return t, nil
}

// ListAssetRows 列出某台账全部行（map 形式，含 id）。
func (r *AssetRepo) ListAssetRows(projectID int64, kind string) ([]map[string]any, error) {
	t, err := GetAssetTableDef(kind)
	if err != nil {
		return nil, err
	}
	q := fmt.Sprintf("SELECT id, %s FROM %s WHERE project_id = ? ORDER BY id",
		strings.Join(t.cols, ", "), t.name)
	rows, err := r.db.Query(q, projectID)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", kind, err)
	}
	defer rows.Close()
	out := []map[string]any{}
	scanTargets := make([]any, 0, len(t.cols)+1)
	for range t.cols {
		var v sql.NullString
		scanTargets = append(scanTargets, &v)
	}
	for rows.Next() {
		var id int64
		m := map[string]any{"id": id}
		args := append([]any{&id}, scanTargets...)
		if err := rows.Scan(args...); err != nil {
			return nil, err
		}
		m["id"] = id
		for i, c := range t.cols {
			ns := scanTargets[i].(*sql.NullString)
			if ns.Valid {
				m[c] = ns.String
			} else {
				m[c] = ""
			}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SaveAssetRow 新增/更新台账行（row 为列名→值 map；id>0 更新）。
func (r *AssetRepo) SaveAssetRow(projectID int64, kind string, row map[string]any) (int64, error) {
	t, err := GetAssetTableDef(kind)
	if err != nil {
		return 0, err
	}
	id := 0
	if v, ok := row["id"].(float64); ok {
		id = int(v)
	} else if v, ok := row["id"].(int64); ok {
		id = int(v)
	}
	values := make([]any, 0, len(t.cols))
	for _, c := range t.cols {
		v := ""
		if raw, ok := row[c]; ok {
			if s, ok2 := raw.(string); ok2 {
				v = s
			} else if raw != nil {
				v = fmt.Sprintf("%v", raw)
			}
		}
		values = append(values, v)
	}

	if id > 0 {
		sets := make([]string, 0, len(t.cols))
		for _, c := range t.cols {
			sets = append(sets, c+" = ?")
		}
		args := append(append([]any{}, values...), id, projectID)
		q := fmt.Sprintf("UPDATE %s SET %s, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND project_id = ?",
			t.name, strings.Join(sets, ", "))
		if _, err := r.db.Exec(q, args...); err != nil {
			return 0, fmt.Errorf("update %s row: %w", kind, err)
		}
		return int64(id), nil
	}

	placeholders := strings.TrimRight(strings.Repeat("?, ", len(t.cols)+1), ", ")
	q := fmt.Sprintf("INSERT INTO %s (project_id, %s) VALUES (%s)",
		t.name, strings.Join(t.cols, ", "), placeholders)
	args := append([]any{projectID}, values...)
	res, err := r.db.Exec(q, args...)
	if err != nil {
		return 0, fmt.Errorf("insert %s row: %w", kind, err)
	}
	return res.LastInsertId()
}

// DeleteAssetRow 删除台账行。
func (r *AssetRepo) DeleteAssetRow(projectID int64, kind string, id int64) error {
	t, err := GetAssetTableDef(kind)
	if err != nil {
		return err
	}
	_, err = r.db.Exec(fmt.Sprintf("DELETE FROM %s WHERE id = ? AND project_id = ?", t.name), id, projectID)
	if err != nil {
		return fmt.Errorf("delete %s row: %w", kind, err)
	}
	return nil
}

// ExportAssetCSVData 导出全部台账（kind → 行集），供 CSV 交付。
func (r *AssetRepo) ExportAssetCSVData(projectID int64) (map[string][]map[string]any, error) {
	out := map[string][]map[string]any{}
	kinds := []string{"structured", "unstructured", "business_mapping", "assignment",
		"processing_scene", "flow", "security_measures"}
	for _, kind := range kinds {
		rows, err := r.ListAssetRows(projectID, kind)
		if err != nil {
			return nil, err
		}
		out[kind] = rows
	}
	return out, nil
}


// ---------------------------------------------------------------------------
// WP2：分类分级草稿流水线（status: pending_review / confirmed）
// ---------------------------------------------------------------------------

// ListClassificationDrafts 项目分类分级台账（含草稿状态/推荐理由，供页面列表）。
func (r *AssetRepo) ListClassificationDrafts(projectID int64) ([]map[string]any, error) {
	rows, err := r.db.Query(`SELECT id, COALESCE(data_name,''), COALESCE(data_category,''),
COALESCE(data_level,''), COALESCE(data_volume,''), COALESCE(storage_location,''),
COALESCE(status,'pending_review'), COALESCE(recommend_reason,''), COALESCE(recommend_confidence,'')
FROM data_classification WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, cat, level, vol, loc, status, reason, conf string
		if err := rows.Scan(&id, &name, &cat, &level, &vol, &loc, &status, &reason, &conf); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{
			"id": id, "data_name": name, "data_category": cat, "data_level": level,
			"data_volume": vol, "storage_location": loc, "status": status,
			"recommend_reason": reason, "recommend_confidence": conf,
		})
	}
	return out, rows.Err()
}

// DeleteClassificationDraft 删除未确认草稿。
func (r *AssetRepo) DeleteClassificationDraft(projectID, id int64) error {
	_, err := r.db.Exec(`DELETE FROM data_classification WHERE id=? AND project_id=? AND status='pending_review'`, id, projectID)
	return err
}

// UpsertClassificationDraft 分类分级草稿落库（status='pending_review'；AC-007）。
func (r *AssetRepo) UpsertClassificationDraft(projectID int64, dataName, dataCategory,
	dataLevel, dataVolume, storageLocation, reason, confidence string) (int64, error) {
	var existing int64
	_ = r.db.QueryRow(`SELECT id FROM data_classification
		WHERE project_id = ? AND data_name = ? LIMIT 1`,
		projectID, dataName).Scan(&existing)
	if existing > 0 {
		_, err := r.db.Exec(`UPDATE data_classification SET
			data_category=?, data_level=?, data_volume=?, storage_location=?,
			status='pending_review', recommend_reason=?, recommend_confidence=?,
			updated_at=CURRENT_TIMESTAMP WHERE id=?`,
			dataCategory, dataLevel, dataVolume, storageLocation, reason, confidence, existing)
		if err != nil {
			return 0, fmt.Errorf("upsert classification draft: %w", err)
		}
		return existing, nil
	}
	res, err := r.db.Exec(`INSERT INTO data_classification
		(project_id, data_name, data_category, data_level, data_volume, storage_location,
		 status, recommend_reason, recommend_confidence)
		VALUES (?, ?, ?, ?, ?, ?, 'pending_review', ?, ?)`,
		projectID, dataName, dataCategory, dataLevel, dataVolume, storageLocation, reason, confidence)
	if err != nil {
		return 0, fmt.Errorf("upsert classification draft: %w", err)
	}
	return res.LastInsertId()
}

// ConfirmClassification 确认草稿（pending_review → confirmed）。
func (r *AssetRepo) ConfirmClassification(projectID, id int64) error {
	_, err := r.db.Exec(`UPDATE data_classification
		SET status = 'confirmed' WHERE id = ? AND project_id = ?`, id, projectID)
	if err != nil {
		return fmt.Errorf("confirm classification: %w", err)
	}
	return nil
}

// CountClassification 分类分级台账记录数（一致性校验数据源）。
func (r *AssetRepo) CountClassification(projectID int64) (int, error) {
	var n int
	err := r.db.QueryRow("SELECT COUNT(*) FROM data_classification WHERE project_id = ?",
		projectID).Scan(&n)
	return n, err
}

// InterviewEstablished 访谈"已建立分级制度"判定（一致性校验数据源）：
// 存在任一评估项（分类分级相关 item_code 前缀 3-2）判定为"符合"。
func (r *AssetRepo) InterviewEstablished(projectID int64) (bool, error) {
	var n int
	err := r.db.QueryRow(`SELECT COUNT(*) FROM interview_results ir
		JOIN interview_items ii ON ii.id = ir.item_id
		WHERE ir.project_id = ? AND ii.item_code LIKE '3-2%' AND ir.result = '符合'`,
		projectID).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ---------------------------------------------------------------------------
// WP7：复评计划仓储
// ---------------------------------------------------------------------------

// ReassessmentPlan 复评计划行。
type ReassessmentPlan struct {
	ID         int64  `json:"id"`
	ProjectID  int64  `json:"project_id"`
	PlannedDate string `json:"planned_date"`
	ScopeNote  string `json:"scope_note,omitempty"`
	Status     string `json:"status"`
	CreatedAt  string `json:"created_at,omitempty"`
}

// CreateReassessmentPlan 创建复评计划。
func (r *AssetRepo) CreateReassessmentPlan(projectID int64, plannedDate, scopeNote string, createdBy int64) (int64, error) {
	res, err := r.db.Exec(`INSERT INTO reassessment_plans (project_id, planned_date, scope_note, created_by)
		VALUES (?, ?, ?, ?)`, projectID, plannedDate, scopeNote, createdBy)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// DueReassessmentPlans 到期计划（planned_date <= today 且 active；惰性策略：打开仪表盘时计算）。
func (r *AssetRepo) DueReassessmentPlans(today string) ([]ReassessmentPlan, error) {
	rows, err := r.db.Query(`SELECT id, project_id, CAST(planned_date AS TEXT) AS planned_date,
		COALESCE(scope_note,''), status, COALESCE(created_at,'') FROM reassessment_plans
		WHERE status = 'active' AND planned_date <= ? ORDER BY planned_date`, today)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReassessmentPlan{}
	for rows.Next() {
		var p ReassessmentPlan
		if err := rows.Scan(&p.ID, &p.ProjectID, &p.PlannedDate, &p.ScopeNote, &p.Status, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetReassessmentPlanStatus 更新计划状态（done/cancelled）。
func (r *AssetRepo) SetReassessmentPlanStatus(id int64, status string) error {
	_, err := r.db.Exec("UPDATE reassessment_plans SET status = ? WHERE id = ?", status, id)
	return err
}
