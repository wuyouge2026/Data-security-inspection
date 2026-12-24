package services

// wp_round7b.go —— 第七轮扩展：权限图谱（ML/NER 之外的纯逻辑项）+ 跨评估趋势曲线。

import (
	"fmt"
	"strings"
	"time"

	"dsra-go/engines/privacygraph"
	"dsra-go/repositories"
)

// PrivacyGraphService 权限图谱服务（AC：who has access to what + 过度授权判定）。
type PrivacyGraphService struct {
	evidence *repositories.EvidenceImportRepo
	assets   *repositories.AssetRepo
	audit    *AuditService
}

// BuildFromFindings 从账号权限类 findings 构建图谱：
// 解析 finding 的 summary/detail 中 "账号 权限 库" 三元文本（层次A 账号清单核查产物）。
// grants 由前端/调用方直接传入（层次A 解析已结构化的账号行）。
func (s *PrivacyGraphService) Build(userID, projectID int64, grants []privacygraph.GrantEntry, ip string) (*privacygraph.PrivilegeGraph, error) {
	if len(grants) == 0 {
		// 从台账/审计兜底：无输入时给空图（前端呈现空态）
		g := privacygraph.BuildPrivilegeGraph(nil)
		return g, nil
	}
	g := privacygraph.BuildPrivilegeGraph(grants)
	s.audit.Log(userID, "图谱", "权限图谱",
		fmt.Sprintf("项目 %d 权限图谱：节点 %d / 边 %d / 过度授权 finding %d 条（草稿待复核）",
			projectID, len(g.Nodes), len(g.Edges), len(g.Findings)),
		map[bool]string{true: "成功", false: "发现风险"}[len(g.Findings) == 0], ip)
	return g, nil
}

// TrendService 跨评估趋势（第七轮 C-8）：按月聚合风险/核查/发现/操作量。
type TrendService struct {
	risks       *repositories.RiskRepo
	evidence    *repositories.EvidenceImportRepo
	trendRepo   *repositories.SchedulerRepo
	audit       *AuditService
}

// SetTrendRepo 注入趋势聚合仓储。
func (s *TrendService) SetTrendRepo(r *repositories.SchedulerRepo) { s.trendRepo = r }

// TrendRepo 聚合查询透传（app 层调用）。
func (s *TrendService) TrendRepo(projectID int64, months int) ([]repositories.TrendPoint, error) {
	if s.trendRepo == nil {
		return nil, fmt.Errorf("trendRepo 未注入")
	}
	return s.trendRepo.TrendByMonth(projectID, months)
}

// TrendReport 趋势报告（含窗口月份数；TrendPoint 定义在 repositories 包）。
type TrendReport struct {
	WindowMonths int                        `json:"window_months"`
	Points       []repositories.TrendPoint  `json:"points"`
}

// trendQuerier 月度聚合 SQL 执行接口（repositories 层注入，保持唯一 SQL 所在地红线）。
type trendQuerier interface {
	TrendByMonth(projectID int64, months int) ([]repositories.TrendPoint, error)
}

// GetTrendViaRepo 趋势查询（app 层便捷入口；经 trendRepo 聚合）。
func (s *TrendService) GetTrendViaRepo(projectID int64, months int) (*TrendReport, error) {
	if months <= 0 || months > 24 {
		months = 12
	}
	points, err := s.TrendRepo(projectID, months)
	if err != nil {
		return nil, err
	}
	return &TrendReport{WindowMonths: months, Points: points}, nil
}

// GetTrend 趋势查询（项目维度；projectID=0 为全库口径）。
func (s *TrendService) GetTrend(userID int64, projectID int64, months int, ip string, q trendQuerier) (*TrendReport, error) {
	if months <= 0 || months > 24 {
		months = 12
	}
	points, err := s.TrendRepo(projectID, months)
	if err != nil {
		return nil, err
	}
	rep := &TrendReport{WindowMonths: months, Points: points}
	s.audit.Log(userID, "报表", "趋势分析",
		fmt.Sprintf("趋势查询：%d 个月窗口，%d 个数据点", months, len(points)), "成功", ip)
	return rep, nil
}

var _ = strings.TrimSpace
var _ = time.Now
var _ = repositories.NewSchedulerRepo
