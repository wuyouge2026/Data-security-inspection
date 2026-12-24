package services

// stats_test.go —— 仪表盘统计回归：等级分布由 危害×可能性 经标准矩阵现算；
// 访谈进度用真实存在的 item_id 列。修复前 stats.go 引用不存在的
// standard_level / item_code 列且静默吞错，两项指标恒为 0。

import (
	"testing"

	"dsra-go/models"
)

func TestDashboardStatsDistribution(t *testing.T) {
	svc := newBundleTestServices(t)
	if err := svc.Bootstrap(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "统计回归项目")

	// 一条风险，评定 5×3 → 标准矩阵应为「重大」
	rid, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全管理", RiskCategory: "策略",
		RiskDescription: "统计回归风险", RiskSource: "访谈",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Risks.Analyze(admin.ID, rid, 5, 3, "127.0.0.1"); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	// 一条访谈结果 → InterviewDone 应为 1
	items, _ := svc.Interviews.LoadItems("")
	if len(items) == 0 {
		t.Fatal("no interview items (bootstrap)")
	}
	if err := svc.Interviews.SaveResults(admin.ID, pid, []models.InterviewResult{
		{ItemID: items[0].ID, TargetType: "企业", Result: "符合"},
	}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	st, err := svc.Stats.Dashboard()
	if err != nil {
		t.Fatalf("dashboard stats: %v", err)
	}
	if st.AnalysesTotal != 1 {
		t.Errorf("analyses_total = %d, want 1", st.AnalysesTotal)
	}
	if st.InterviewDone != 1 {
		t.Errorf("interview_done = %d, want 1 (item_id 口径)", st.InterviewDone)
	}
	if st.RiskLevels["重大"] != 1 {
		t.Errorf("risk_levels[重大] = %d, want 1; got %+v", st.RiskLevels["重大"], st.RiskLevels)
	}
	total := 0
	for _, lv := range []string{"重大", "高", "中", "低", "轻微"} {
		total += st.RiskLevels[lv]
	}
	if total != 1 {
		t.Errorf("risk_levels total = %d, want 1; got %+v", total, st.RiskLevels)
	}
}
