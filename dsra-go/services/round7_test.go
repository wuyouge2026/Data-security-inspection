package services

// round7_test.go —— 第七轮差距修复回归：例外清单 / 调度器 / 资产评分 / 合规映射 / 数据源枚举。

import (
	"path/filepath"
	"testing"

	"dsra-go/engines/layera"
	"dsra-go/models"
)

// ① 敏感扫描例外清单（对齐 Macie allow list）。
func TestSensitiveAllowList(t *testing.T) {
	al := layera.LoadAllowList("../../rules")
	if al.Count < 3 {
		t.Errorf("allow list count = %d, want >=3", al.Count)
	}
	if !al.Allowed("330106199001011234") {
		t.Error("exact text allow failed")
	}
	if !al.Allowed("TEST-11010519491231002X") {
		t.Error("regex allow failed")
	}
	if al.Allowed("11010519491231002X") {
		t.Error("normal value should not be allowed")
	}
}

// ② 发现任务调度器：创建→到期→执行分派→结果回写→间隔内不重复。
func TestSchedulerDueAndRun(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "调度器项目")

	id, err := svc.Sched.Create(admin.ID, pid, "周期核查", "tech_check",
		filepath.Join("..", "testdata", "golden", "tc_mysql.cnf"), 1, "", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	results, err := svc.Sched.RunDueJobs(admin.ID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range results {
		if r["id"].(int64) == id {
			found = true
			if r["status"] == "failed" {
				t.Errorf("tech_check task failed: %+v", r)
			}
		}
	}
	if !found {
		t.Errorf("created job not executed: %+v", results)
	}
	results2, _ := svc.Sched.RunDueJobs(admin.ID, "127.0.0.1")
	for _, r := range results2 {
		if r["id"].(int64) == id {
			t.Error("job should not be due again within interval")
		}
	}
	if _, err := svc.Sched.Create(admin.ID, pid, "主动扫描", "layerb", "10.0.0.0/24", 1, "", "127.0.0.1"); err == nil {
		t.Error("layerb task without scope_ref should fail")
	}
}

// ③ 资产级风险聚合评分（可解释加权公式）。
// AUD-P1-09：已分析（英文等级 high）风险必须抬升资产风险维度分。
func TestAssetRiskScoresCountsAnalyzedRisk(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "资产评分含已分析风险")
	if _, err := svc.Assets.SaveRow(admin.ID, pid, "structured",
		map[string]any{"app_system": "核心业务系统", "database_name": "mysql",
			"table_name": "user", "field_name": "phone", "field_description": "重要"}, ""); err != nil {
		t.Fatal(err)
	}
	rid, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全技术", RiskCategory: "3-2. 身份鉴别与访问控制",
		RiskDescription: "弱口令和未定期更换密码", AffectedAssets: "核心业务系统",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	// 批量评定入库（level=high，英文）
	if _, err := svc.Risks.AnalyzeBatch(admin.ID, []int64{rid}, 5, 3, ""); err != nil {
		t.Fatal(err)
	}
	scores, err := svc.AssetScore.GetAssetRiskScores(admin.ID, pid, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range scores {
		if s.AppSystem == "核心业务系统" {
			found = true
			if s.Dimensions["risk"] == 0 {
				t.Fatalf("AUD-P1-09：已分析 high 风险的资产 risk 维度仍为 0（英文等级不在词表）: %+v", s)
			}
		}
	}
	if !found {
		t.Fatalf("asset score missing: %+v", scores)
	}
}

func TestAssetRiskScores(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "资产评分项目")
	if _, err := svc.Assets.SaveRow(admin.ID, pid, "structured",
		map[string]any{"app_system": "核心业务系统", "database_name": "mysql",
			"table_name": "user", "field_name": "phone", "field_description": "重要"}, ""); err != nil {
		t.Fatal(err)
	}
	scores, err := svc.AssetScore.GetAssetRiskScores(admin.ID, pid, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range scores {
		if s.AppSystem == "核心业务系统" {
			found = true
			if s.Score < 20 || s.Dimensions["sensitive"] == 0 {
				t.Errorf("score = %+v (sensitive dimension should reflect 重要数据)", s)
			}
			if s.Level == "" {
				t.Errorf("level empty: %+v", s)
			}
		}
	}
	if !found {
		t.Errorf("asset score missing: %+v", scores)
	}
}

// ⑤ 合规映射：等保 2.0/DSMM/密码应用/数安法/个保法（公安部标准口径）。
func TestComplianceMapping(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "合规映射项目")

	m, err := svc.Compliance.Load()
	if err != nil {
		t.Fatal(err)
	}
	if m.Version == "" || len(m.Standards) < 4 || len(m.Mappings) < 10 {
		t.Errorf("mapping table incomplete: standards=%d mappings=%d", len(m.Standards), len(m.Mappings))
	}
	hit, ok, _ := svc.Compliance.MapForItem("3-4-1-001")
	if !ok || hit == nil || len(hit.GBT22239) == 0 {
		t.Errorf("map for 3-4-1-001 = %+v", hit)
	}
	hit3, ok3, _ := svc.Compliance.MapForItem("3-5-1-001")
	if !ok3 || len(hit3.PIPL) == 0 {
		t.Errorf("PIPL mapping missing for 3-5-1: %+v", hit3)
	}
	// 造一条技术核查结果（verdict 聚合数据源）
	if _, err := svc.TechChecks.RunFile(admin.ID, pid,
		filepath.Join("..", "testdata", "golden", "tc_mysql.cnf"), "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	rows, err := svc.Compliance.Report(admin.ID, pid, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Error("compliance report rows should not be empty")
	}
	for _, r := range rows {
		if len(r.ItemCodes) == 0 {
			t.Errorf("report row without covered items: %s %s", r.Standard, r.Clause)
		}
	}
}

// ④ 数据源枚举：组件协议不合法输入降级诊断（无真实库）。
func TestEnumerateValidation(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	if _, err := svc.Enum.EnumerateAndDraft(admin.ID, 1,
		EnumerationRequest{Component: "", Host: "10.0.0.1"}, ""); err == nil {
		t.Error("empty component should fail")
	}
	if _, err := svc.Enum.EnumerateAndDraft(admin.ID, 1,
		EnumerationRequest{Component: "no_such", Host: "10.0.0.1"}, ""); err == nil {
		t.Error("unknown component should fail with diagnostic")
	}
}
