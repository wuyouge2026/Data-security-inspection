package repositories

// scheduler.go —— 成熟 DSPM 口径的发现任务调度器（0021 已登记为单机惰性执行）：
// 任务持久化 + 到期查询 + 运行结果回写；执行采用"启动/仪表盘打开时到期任务串行执行"
// 的惰性策略（单机可靠优先，不引入后台线程——对齐 WP7 提醒策略）。

import (
	"database/sql"
	"fmt"
	"time"
)

// SchedulerRepo 发现任务调度仓储。
type SchedulerRepo struct{ db *sql.DB }

// NewSchedulerRepo 构造。
func NewSchedulerRepo(db *sql.DB) *SchedulerRepo { return &SchedulerRepo{db: db} }

// ScheduledJob 调度任务行。
type ScheduledJob struct {
	ID          int64      `json:"id"`
	ProjectID   int64      `json:"project_id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"` // tech_check|sensitive_scan|depth|layerb|batch
	Target      string     `json:"target"`
	IntervalHrs int        `json:"interval_hours"`
	LastRunAt   *time.Time `json:"last_run_at,omitempty"`
	LastResult  string     `json:"last_result,omitempty"`
	Enabled     bool       `json:"enabled"`
	ScopeRef    string     `json:"scope_ref,omitempty"`
}

// Create 新建调度任务。
func (r *SchedulerRepo) Create(projectID int64, name, kind, target string,
	intervalHrs int, scopeRef string, createdBy int64) (int64, error) {
	if intervalHrs < 1 {
		intervalHrs = 168
	}
	res, err := r.db.Exec(`INSERT INTO scheduled_jobs
		(project_id, name, kind, target, interval_hours, scope_ref, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		projectID, name, kind, target, intervalHrs, scopeRef, createdBy)
	if err != nil {
		return 0, fmt.Errorf("create scheduled job: %w", err)
	}
	return res.LastInsertId()
}

// List 项目全部调度任务。
func (r *SchedulerRepo) List(projectID int64) ([]ScheduledJob, error) {
	rows, err := r.db.Query(`SELECT id, project_id, name, kind, target, interval_hours,
		last_run_at, COALESCE(last_result,''), enabled, COALESCE(scope_ref,'')
		FROM scheduled_jobs WHERE project_id = ? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScheduledJob{}
	for rows.Next() {
		var j ScheduledJob
		var last sql.NullTime
		var enabled int
		if err := rows.Scan(&j.ID, &j.ProjectID, &j.Name, &j.Kind, &j.Target, &j.IntervalHrs,
			&last, &j.LastResult, &enabled, &j.ScopeRef); err != nil {
			return nil, err
		}
		if last.Valid {
			j.LastRunAt = &last.Time
		}
		j.Enabled = enabled == 1
		out = append(out, j)
	}
	return out, rows.Err()
}

// DueJobs 到期任务（enabled 且 (last_run_at 为空 或 距上次运行 >= interval_hours)）。
func (r *SchedulerRepo) DueJobs() ([]ScheduledJob, error) {
	rows, err := r.db.Query(`SELECT id, project_id, name, kind, target, interval_hours,
		last_run_at, COALESCE(last_result,''), enabled, COALESCE(scope_ref,'')
		FROM scheduled_jobs
		WHERE enabled = 1 AND (last_run_at IS NULL
			OR last_run_at <= datetime('now', '-' || interval_hours || ' hours'))
		ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScheduledJob{}
	for rows.Next() {
		var j ScheduledJob
		var last sql.NullTime
		var enabled int
		if err := rows.Scan(&j.ID, &j.ProjectID, &j.Name, &j.Kind, &j.Target, &j.IntervalHrs,
			&last, &j.LastResult, &enabled, &j.ScopeRef); err != nil {
			return nil, err
		}
		if last.Valid {
			j.LastRunAt = &last.Time
		}
		j.Enabled = enabled == 1
		out = append(out, j)
	}
	return out, rows.Err()
}

// RecordRun 回写运行结果。
func (r *SchedulerRepo) RecordRun(id int64, result string) error {
	_, err := r.db.Exec(`UPDATE scheduled_jobs
		SET last_run_at = CURRENT_TIMESTAMP, last_result = ? WHERE id = ?`, result, id)
	return err
}

// SetEnabled 启停任务。
func (r *SchedulerRepo) SetEnabled(id int64, enabled bool) error {
	_, err := r.db.Exec("UPDATE scheduled_jobs SET enabled = ? WHERE id = ?", map[bool]int{true: 1, false: 0}[enabled], id)
	return err
}

// Delete 删除任务。
func (r *SchedulerRepo) Delete(id int64) error {
	_, err := r.db.Exec("DELETE FROM scheduled_jobs WHERE id = ?", id)
	return err
}

// TrendPoint 月度聚合点（跨评估趋势，第七轮 C-8）。
type TrendPoint = struct {
	Month      string `json:"month"`
	Risks      int    `json:"risks"`
	TechChecks int    `json:"tech_checks"`
	Findings   int    `json:"findings"`
	Operations int    `json:"operations"`
}

// TrendByMonth 月度聚合（risks/tech_check_results/evidence_findings/operation_logs 按
// created_at 月份 GROUP BY；months 为窗口大小）。
// monthCounts 单表按月聚合（查询/扫描错误向上返回；修复 P2 吞错致趋势曲线
// 无声变空、排障无线索）。
func (r *SchedulerRepo) monthCounts(q string, args ...any) (map[string]int, error) {
	rows, err := r.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		m[k] = n
	}
	return m, rows.Err()
}

// TrendByMonth 月度聚合点（risks/tech_check_results/evidence_findings/operation_logs
// 按 created_at 月份 GROUP BY；months 为窗口大小）。
func (r *SchedulerRepo) TrendByMonth(projectID int64, months int) ([]TrendPoint, error) {
	risksByMonth, err := r.monthCounts(`SELECT strftime('%Y-%m', created_at) m, COUNT(*) FROM risks
		WHERE (? = 0 OR project_id = ?) AND created_at >= datetime('now', '-' || ? || ' months')
		GROUP BY m`, projectID, projectID, months)
	if err != nil {
		return nil, fmt.Errorf("风险趋势: %w", err)
	}
	tcByMonth, err := r.monthCounts(`SELECT strftime('%Y-%m', created_at) m, COUNT(*) FROM tech_check_results
		WHERE (? = 0 OR project_id = ?) AND created_at >= datetime('now', '-' || ? || ' months')
		GROUP BY m`, projectID, projectID, months)
	if err != nil {
		return nil, fmt.Errorf("核查趋势: %w", err)
	}
	fByMonth, err := r.monthCounts(`SELECT strftime('%Y-%m', created_at) m, COUNT(*) FROM evidence_findings
		WHERE (? = 0 OR project_id = ?) AND created_at >= datetime('now', '-' || ? || ' months')
		GROUP BY m`, projectID, projectID, months)
	if err != nil {
		return nil, fmt.Errorf("发现趋势: %w", err)
	}
	opByMonth, err := r.monthCounts(`SELECT strftime('%Y-%m', created_at) m, COUNT(*) FROM operation_logs
		WHERE created_at >= datetime('now', '-' || ? || ' months')
		GROUP BY m`, months)
	if err != nil {
		return nil, fmt.Errorf("操作趋势: %w", err)
	}
	// 合并月键
	seen := map[string]bool{}
	var monthsKeys []string
	for k := range risksByMonth {
		if !seen[k] {
			seen[k] = true
			monthsKeys = append(monthsKeys, k)
		}
	}
	for k := range tcByMonth {
		if !seen[k] {
			seen[k] = true
			monthsKeys = append(monthsKeys, k)
		}
	}
	for k := range fByMonth {
		if !seen[k] {
			seen[k] = true
			monthsKeys = append(monthsKeys, k)
		}
	}
	for k := range opByMonth {
		if !seen[k] {
			seen[k] = true
			monthsKeys = append(monthsKeys, k)
		}
	}
	sortStrings(monthsKeys)
	result := []TrendPoint{}
	for _, m := range monthsKeys {
		result = append(result, TrendPoint{
			Month: m, Risks: risksByMonth[m], TechChecks: tcByMonth[m],
			Findings: fByMonth[m], Operations: opByMonth[m],
		})
	}
	return result, nil
}

func sortStrings(s []string) {
	for i := 0; i < len(s); i++ {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}
