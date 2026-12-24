package repositories

import (
	"database/sql"
	"errors"
	"fmt"
)

// WhitelistRepo 白名单仓储（误报抑制与例外管理）。
type WhitelistRepo struct{ db *sql.DB }

// NewWhitelistRepo 构造。
func NewWhitelistRepo(db *sql.DB) *WhitelistRepo { return &WhitelistRepo{db: db} }

// WhitelistRule 白名单规则行。
type WhitelistRule struct {
	ID             int64
	ProjectID      int64 // 0 = 全局
	RuleType       string
	Pattern        string
	Note           string
	Enabled        bool
	HitCount       int
	EffectiveFrom  string
	EffectiveUntil string
	CreatedBy      int64
}

const whitelistCols = `id, project_id, rule_type, pattern, COALESCE(note,''), enabled,
	hit_count, COALESCE(effective_from,''), COALESCE(effective_until,''), COALESCE(created_by,0)`

func scanWhitelistRow(row interface{ Scan(...any) error }) (WhitelistRule, error) {
	w := WhitelistRule{}
	var enabled sql.NullBool
	err := row.Scan(&w.ID, &w.ProjectID, &w.RuleType, &w.Pattern, &w.Note,
		&enabled, &w.HitCount, &w.EffectiveFrom, &w.EffectiveUntil, &w.CreatedBy)
	if err != nil {
		return w, err
	}
	w.Enabled = enabled.Valid && enabled.Bool
	return w, nil
}

// AddWhitelistRule 新增规则。
func (r *WhitelistRepo) AddWhitelistRule(w *WhitelistRule) (int64, error) {
	var createdBy any
	if w.CreatedBy > 0 {
		createdBy = w.CreatedBy
	}
	res, err := r.db.Exec(`INSERT INTO whitelist_rules
		(project_id, rule_type, pattern, note, enabled, effective_from, effective_until, created_by)
		VALUES (?, ?, ?, ?, 1, ?, ?, ?)`,
		w.ProjectID, w.RuleType, w.Pattern, w.Note, w.EffectiveFrom, w.EffectiveUntil, createdBy)
	if err != nil {
		return 0, fmt.Errorf("insert whitelist rule: %w", err)
	}
	return res.LastInsertId()
}

// ListWhitelistRules 规则列表（projectID=0 仅全局；>0 含全局 + 项目专属）。
func (r *WhitelistRepo) ListWhitelistRules(projectID int64) ([]WhitelistRule, error) {
	rows, err := r.db.Query("SELECT "+whitelistCols+" FROM whitelist_rules "+
		"WHERE project_id = 0 OR project_id = ? ORDER BY id", projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WhitelistRule{}
	for rows.Next() {
		w, err := scanWhitelistRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// DeleteWhitelistRule 删除规则（可限定项目归属）。
func (r *WhitelistRepo) DeleteWhitelistRule(id, projectID int64) error {
	if projectID > 0 {
		_, err := r.db.Exec(
			"DELETE FROM whitelist_rules WHERE id = ? AND project_id IN (0, ?)", id, projectID)
		return err
	}
	_, err := r.db.Exec("DELETE FROM whitelist_rules WHERE id = ?", id)
	return err
}

// IncrementHit 命中计数 +1。
func (r *WhitelistRepo) IncrementHit(id int64) {
	_, _ = r.db.Exec("UPDATE whitelist_rules SET hit_count = hit_count + 1 WHERE id = ?", id)
}

// ErrWhitelistDeleted 删除哨兵（保留给服务层判别）。
var ErrWhitelistDeleted = errors.New("whitelist rule deleted")
