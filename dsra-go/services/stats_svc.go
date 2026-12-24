package services

// stats_svc.go —— 仪表盘统计服务（前端图表数据源）。

import "dsra-go/repositories"

// StatsService 统计服务。
type StatsService struct{ repo *repositories.StatsRepo }

// Dashboard 仪表盘统计。
func (s *StatsService) Dashboard() (*repositories.DashboardStats, error) {
	return s.repo.Collect()
}
