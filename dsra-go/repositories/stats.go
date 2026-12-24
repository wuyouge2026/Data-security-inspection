package repositories

// stats.go —— 仪表盘统计聚合（前端图表数据源）。

import (
	"database/sql"
	"fmt"
)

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

	// HLPairs 危害×可能性组合计数（内部中间结果，由服务层经标准矩阵
	// 现算等级分布后清空；不对前端序列化）。
	HLPairs []HLCount `json:"-"`
}

// HLCount 危害×可能性组合计数。
type HLCount struct {
	Hazard     int `json:"hazard"`
	Likelihood int `json:"likelihood"`
	Count      int `json:"count"`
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
	// 修复：interview_results 无 item_code 列（0005 重建后仅有 item_id），
	// 原查询必错且被静默吞掉，访谈进度恒为 0。
	if err := getInt("SELECT COUNT(DISTINCT item_id) FROM interview_results", &s.InterviewDone); err != nil {
		return nil, fmt.Errorf("统计访谈进度: %w", err)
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
	// 修复：risk_analysis 无 standard_level 列（原查询必错且静默吞错，等级分布恒 0）。
	// 改为查真实的 危害×可能性 组合计数，由服务层经 riskengine 标准矩阵现算分布。
	rows, err := r.db.Query(`SELECT hazard_level, likelihood, COUNT(*)
		FROM risk_analysis
		WHERE hazard_level IS NOT NULL AND likelihood IS NOT NULL
		GROUP BY hazard_level, likelihood`)
	if err != nil {
		return nil, fmt.Errorf("统计风险等级分布: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var h, l, n int
		if err := rows.Scan(&h, &l, &n); err != nil {
			return nil, fmt.Errorf("读取等级分布行: %w", err)
		}
		s.HLPairs = append(s.HLPairs, HLCount{Hazard: h, Likelihood: l, Count: n})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取等级分布: %w", err)
	}
	return s, nil
}
