package services

// stats_svc.go —— 仪表盘统计服务（前端图表数据源）。

import (
	"dsra-go/repositories"
	"dsra-go/riskengine"
)

// StatsService 统计服务。
type StatsService struct{ repo *repositories.StatsRepo }

// Dashboard 仪表盘统计。
// 标准等级分布由 危害×可能性 组合计数经 9.3 标准矩阵现算（与报告/评定口径一致），
// 修复前 stats 引用不存在的 standard_level 列导致分布恒为 0。
func (s *StatsService) Dashboard() (*repositories.DashboardStats, error) {
	st, err := s.repo.Collect()
	if err != nil {
		return nil, err
	}
	for _, p := range st.HLPairs {
		st.RiskLevels[riskengine.ClassifyStandard(p.Hazard, p.Likelihood)] += p.Count
	}
	st.HLPairs = nil
	return st, nil
}
