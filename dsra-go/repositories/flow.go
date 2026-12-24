package repositories

// flow.go —— 数据流图（GB/T 45577 7.4；表 data_flow_diagrams 项目唯一 UPSERT）。

import (
	"database/sql"
	"fmt"
)

// FlowDiagramRepo 数据流图仓储。
type FlowDiagramRepo struct{ db *sql.DB }

// NewFlowDiagramRepo 构造。
func NewFlowDiagramRepo(db *sql.DB) *FlowDiagramRepo { return &FlowDiagramRepo{db: db} }

// FlowDiagram 数据流图（节点/边为前端画布 JSON）。
type FlowDiagram struct {
	Title     string `json:"title"`
	NodesJSON string `json:"nodes_json"`
	EdgesJSON string `json:"edges_json"`
}

// Upsert 保存（项目唯一）。
func (r *FlowDiagramRepo) Upsert(projectID int64, d FlowDiagram) error {
	_, err := r.db.Exec(`INSERT INTO data_flow_diagrams (project_id, title, nodes_json, edges_json)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(project_id) DO UPDATE SET
			title = excluded.title,
			nodes_json = excluded.nodes_json,
			edges_json = excluded.edges_json,
			updated_at = CURRENT_TIMESTAMP`,
		projectID, d.Title, d.NodesJSON, d.EdgesJSON)
	if err != nil {
		return fmt.Errorf("upsert flow diagram: %w", err)
	}
	return nil
}

// Get 读取（无图返回 ErrNoRows）。
func (r *FlowDiagramRepo) Get(projectID int64) (*FlowDiagram, error) {
	row := r.db.QueryRow(`SELECT title, nodes_json, edges_json
		FROM data_flow_diagrams WHERE project_id = ?`, projectID)
	var d FlowDiagram
	if err := row.Scan(&d.Title, &d.NodesJSON, &d.EdgesJSON); err != nil {
		return nil, err
	}
	return &d, nil
}
