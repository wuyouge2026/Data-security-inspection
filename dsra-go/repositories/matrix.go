package repositories

// matrix.go —— 通信矩阵聚合与评估快照对比（对齐 Python comm_matrix.py H /
// snapshot_compare.py D 的数据口径；Excel 多工作表以 CSV 分段导出替代，
// Excel 可直接打开，Go 侧避免重量级 xlsx 依赖）。
//
// 矩阵数据来源（均为本地已有数据，无需流量采集，与 Python 口径一致）：
//   - 层次B/技术核查 findings 的 host:port、服务与版本（evidence_findings.target_json）
//   - 数据资产台账（data_asset_structured：应用系统/数据库/表/字段）
//
// 快照对比：两次证据导入的 findings 按自然键 (rule_id, target_json, summary_text)
// 记录级 diff（新增/删除/变更），与 Python snapshot_compare.py 四类记录口径对齐。

import (
	"database/sql"
	"encoding/json"
	"fmt"
)

// CommMatrixRow 网络服务矩阵行。
type CommMatrixRow struct {
	Host       string `json:"host"`
	Port       string `json:"port"`
	Service    string `json:"service"`
	Version    string `json:"version,omitempty"`
	Category   string `json:"category,omitempty"`
	Source     string `json:"source"` // 来源导入名
	ReviewStatus string `json:"review_status,omitempty"`
}

// AssetMatrixRow 数据资产矩阵行。
type AssetMatrixRow struct {
	AppSystem    string `json:"app_system"`
	DatabaseName string `json:"database_name"`
	TableName    string `json:"table_name"`
	FieldName    string `json:"field_name"`
	FieldDesc    string `json:"field_description,omitempty"`
	DataVolume   string `json:"data_volume,omitempty"`
}

// CommMatrix 矩阵聚合结果。
type CommMatrix struct {
	NetworkRows []CommMatrixRow `json:"network_rows"`
	AssetRows   []AssetMatrixRow `json:"asset_rows"`
}

// MatrixRepo 矩阵/对比仓储。
type MatrixRepo struct{ db *sql.DB }

// NewMatrixRepo 构造。
func NewMatrixRepo(db *sql.DB) *MatrixRepo { return &MatrixRepo{db: db} }

// BuildCommMatrix 聚合通信矩阵（网络服务段 + 数据资产段）。
func (r *MatrixRepo) BuildCommMatrix(projectID int64) (*CommMatrix, error) {
	m := &CommMatrix{
		NetworkRows: []CommMatrixRow{},
		AssetRows:   []AssetMatrixRow{},
	}

	// 段1：网络服务矩阵 —— findings 的 target_json 中 host/port/service/version
	rows, err := r.db.Query(`
		SELECT COALESCE(f.target_json, ''), COALESCE(f.category, ''),
		       COALESCE(f.review_status, ''), COALESCE(i.source_name, '')
		FROM evidence_findings f
		LEFT JOIN evidence_imports i ON i.id = f.import_id
		WHERE f.project_id = ?
		ORDER BY i.id, f.rule_id`, projectID)
	if err != nil {
		return nil, fmt.Errorf("matrix findings query: %w", err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var targetJSON, category, reviewStatus, source string
		if err := rows.Scan(&targetJSON, &category, &reviewStatus, &source); err != nil {
			return nil, err
		}
		if targetJSON == "" {
			continue
		}
		var obj map[string]any
		if json.Unmarshal([]byte(targetJSON), &obj) != nil {
			continue
		}
		host, _ := obj["host"].(string)
		if host == "" {
			continue
		}
		port := jsonStr(obj, "port")
		service, _ := obj["service"].(string)
		if service == "" {
			service = category
		}
		version, _ := obj["version"].(string)
		key := host + "|" + port + "|" + service
		if seen[key] {
			continue
		}
		seen[key] = true
		m.NetworkRows = append(m.NetworkRows, CommMatrixRow{
			Host: host, Port: port, Service: service, Version: version,
			Category: category, Source: source, ReviewStatus: reviewStatus,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// 段2：数据资产矩阵（结构化资产：应用系统 × 数据库 × 表 × 字段）
	arows, err := r.db.Query(`
		SELECT COALESCE(app_system, ''), COALESCE(database_name, ''),
		       COALESCE(table_name, ''), COALESCE(field_name, ''),
		       COALESCE(field_description, ''), COALESCE(data_volume, '')
		FROM data_asset_structured WHERE project_id = ?
		ORDER BY app_system, database_name, table_name, field_name`, projectID)
	if err != nil {
		return nil, fmt.Errorf("matrix asset query: %w", err)
	}
	defer arows.Close()
	for arows.Next() {
		var row AssetMatrixRow
		if err := arows.Scan(&row.AppSystem, &row.DatabaseName, &row.TableName,
			&row.FieldName, &row.FieldDesc, &row.DataVolume); err != nil {
			return nil, err
		}
		m.AssetRows = append(m.AssetRows, row)
	}
	return m, arows.Err()
}

func jsonStr(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	if v, ok := m[key].(float64); ok {
		return fmt.Sprintf("%d", int(v))
	}
	return ""
}

// SnapshotDiffRow 快照对比差异行。
type SnapshotDiffRow struct {
	Diff     string `json:"diff"` // added | removed | changed
	RuleID   string `json:"rule_id"`
	Target   string `json:"target"`
	Summary  string `json:"summary"`
	OldValue string `json:"old_value,omitempty"`
	NewValue string `json:"new_value,omitempty"`
}

// SnapshotDiff 两次证据导入的 findings 记录级 diff。
func (r *MatrixRepo) SnapshotDiff(projectID, importA, importB int64) (*DiffReport, error) {
	load := func(importID int64) (map[string]FindingRow, error) {
		rows, err := r.ListFindingsForImport(projectID, importID)
		if err != nil {
			return nil, err
		}
		out := map[string]FindingRow{}
		for _, f := range rows {
			key := f.RuleID + "|" + f.TargetJSON + "|" + f.SummaryText
			out[key] = f
		}
		return out, nil
	}
	oldMap, err := load(importA)
	if err != nil {
		return nil, err
	}
	newMap, err := load(importB)
	if err != nil {
		return nil, err
	}
	rep := &DiffReport{Added: []SnapshotDiffRow{}, Removed: []SnapshotDiffRow{}, Changed: []SnapshotDiffRow{}}
	for k, nf := range newMap {
		if _, ok := oldMap[k]; !ok {
			rep.Added = append(rep.Added, SnapshotDiffRow{
				Diff: "added", RuleID: nf.RuleID, Target: nf.TargetJSON, Summary: nf.SummaryText,
			})
			continue
		}
		of := oldMap[k]
		if of.Verdict != nf.Verdict || of.ReviewStatus != nf.ReviewStatus {
			rep.Changed = append(rep.Changed, SnapshotDiffRow{
				Diff: "changed", RuleID: nf.RuleID, Target: nf.TargetJSON, Summary: nf.SummaryText,
				OldValue: of.Verdict + "/" + of.ReviewStatus,
				NewValue: nf.Verdict + "/" + nf.ReviewStatus,
			})
		}
	}
	for k, of := range oldMap {
		if _, ok := newMap[k]; !ok {
			rep.Removed = append(rep.Removed, SnapshotDiffRow{
				Diff: "removed", RuleID: of.RuleID, Target: of.TargetJSON, Summary: of.SummaryText,
			})
		}
	}
	rep.Summary = fmt.Sprintf("对比导入 %d → %d：新增 %d / 删除 %d / 变更 %d",
		importA, importB, len(rep.Added), len(rep.Removed), len(rep.Changed))
	return rep, nil
}

// DiffReport 对比报告。
type DiffReport struct {
	ImportA  int64            `json:"import_a"`
	ImportB  int64            `json:"import_b"`
	Summary  string           `json:"summary"`
	Added    []SnapshotDiffRow `json:"added"`
	Removed  []SnapshotDiffRow `json:"removed"`
	Changed  []SnapshotDiffRow `json:"changed"`
}

// ListFindingsForImport 导入批次内全部 findings。
func (r *MatrixRepo) ListFindingsForImport(projectID, importID int64) ([]FindingRow, error) {
	rows, err := r.db.Query("SELECT "+findingCols+" FROM evidence_findings WHERE project_id = ? AND import_id = ?",
		projectID, importID)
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
