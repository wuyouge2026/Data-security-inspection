package repositories

// report_edit.go —— 报告章节编辑（预览/编辑能力对齐 Python report_generation_widget）。

import (
	"database/sql"
	"fmt"
)

// ReportEditRepo 报告编辑仓储。
type ReportEditRepo struct{ db *sql.DB }

// NewReportEditRepo 构造。
func NewReportEditRepo(db *sql.DB) *ReportEditRepo { return &ReportEditRepo{db: db} }

// ReportEdit 单章节编辑。
type ReportEdit struct {
	Chapter   string `json:"chapter"`
	Content   string `json:"content"`
	UpdatedBy int64  `json:"updated_by"`
	UpdatedAt string `json:"updated_at"`
}

// UpsertEdit 保存章节编辑（UPSERT）。
func (r *ReportEditRepo) UpsertEdit(projectID int64, chapter, content string, userID int64) error {
	_, err := r.db.Exec(`INSERT INTO report_edits (project_id, chapter, content, updated_by)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(project_id, chapter) DO UPDATE SET
			content = excluded.content,
			updated_by = excluded.updated_by,
			updated_at = CURRENT_TIMESTAMP`,
		projectID, chapter, content, userID)
	if err != nil {
		return fmt.Errorf("upsert report edit: %w", err)
	}
	return nil
}

// ListByProject 项目全部章节编辑（按章节排序）。
func (r *ReportEditRepo) ListByProject(projectID int64) ([]ReportEdit, error) {
	rows, err := r.db.Query(`SELECT chapter, content, COALESCE(updated_by,0),
		COALESCE(updated_at, '') FROM report_edits WHERE project_id = ? ORDER BY chapter`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReportEdit{}
	for rows.Next() {
		var e ReportEdit
		if err := rows.Scan(&e.Chapter, &e.Content, &e.UpdatedBy, &e.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
