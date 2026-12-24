package repositories

// stats.go —— 仪表盘统计聚合（前端图表数据源）。

import "database/sql"

// StatsRepo 统计仓储。
type StatsRepo struct{ db *sql.DB }

// NewStatsRepo 构造。
func NewStatsRepo(db *sql.DB) *StatsRepo { return &StatsRepo{db: db} }

// DashboardStats 仪表盘统计（全库口径 + 可选项目聚焦）。
type DashboardStats struct {
	Projects          int            `json:"projects"`
	Users             int            `json:"users"`
	RiskLevels        map[string]int `json:"risk_levels"`
	AnalysesTotal     int            `json:"analyses_total"`
	InterviewItems    int            `json:"interview_items"`
	InterviewDone     int            `json:"interview_done"`
	EvidenceImports   int            `json:"evidence_imports"`
	EvidencePending   int            `json:"evidence_pending"`
	TechChecks        int            `json:"tech_checks"`
	ReportsGenerated  int            `json:"reports_generated"`
}

// Collect 汇总统计（分析等级分布取 risk_analysis.standard_level）。
func (r *StatsRepo) Collect() (*DashboardStats, error) {
	s := &DashboardStats{RiskLevels: map[string]int{"重大": 0, "高": 0, "中": 0, "低": 0, "轻微": 0}}
	getInt := func(q string, dst *int) error {
		return r.db.QueryRow(q).Scan(dst)
	}
	if err := getInt("SELECT COUNT(*) FROM projects", &s.Projects); err != nil {
		return nil, err
	}
	if err := getInt("SELECT COUNT(*) FROM users", &s.Users); err != nil {
		return nil, err
	}
	if err := getInt("SELECT COUNT(*) FROM risk_analysis", &s.AnalysesTotal); err != nil {
		return nil, err
	}
	if err := getInt("SELECT COUNT(*) FROM interview_items", &s.InterviewItems); err != nil {
		return nil, err
	}
	if err := getInt("SELECT COUNT(DISTINCT item_code) FROM interview_results", &s.InterviewDone); err != nil {
		s.InterviewDone = 0
	}
	if err := getInt("SELECT COUNT(*) FROM evidence_imports", &s.EvidenceImports); err != nil {
		return nil, err
	}
	if err := getInt("SELECT COUNT(*) FROM evidence_findings WHERE review_status = 'pending' OR review_status = ''", &s.EvidencePending); err != nil {
		s.EvidencePending = 0
	}
	if err := getInt("SELECT COUNT(*) FROM tech_check_results", &s.TechChecks); err != nil {
		return nil, err
	}
	if err := getInt("SELECT COUNT(*) FROM report_history", &s.ReportsGenerated); err != nil {
		return nil, err
	}
	rows, err := r.db.Query(`SELECT COALESCE(standard_level, '未评定'), COUNT(*)
		FROM risk_analysis GROUP BY COALESCE(standard_level, '未评定')`)
	if err != nil {
		return s, nil // 等级分布失败不阻塞整体统计
	}
	defer rows.Close()
	for rows.Next() {
		var level string
		var n int
		if err := rows.Scan(&level, &n); err == nil {
			s.RiskLevels[level] = n
		}
	}
	return s, nil
}
