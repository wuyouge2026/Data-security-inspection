package services

// generate_all_test.go —— 三源统一风险生成端到端验证：
// 管理访谈（interview_results）/ 文档查验（tech_check_results confirmed）/
// 安全核查（evidence_findings confirmed 补漏）→ GenerateFromAllSources →
// 各源计数 / 维度映射 / 幂等去重 / 审计留痕。

import (
	"strings"
	"testing"

	"dsra-go/repositories"
)

func TestGenerateFromAllSourcesFlow(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "三源风险生成验证项目")

	// ---- 源1：管理访谈（1 条不符合 → 1 条风险；1 条符合不生成）----
	_, itemsList, err := svc.Interviews.LoadQuestionBank(pid)
	if err != nil {
		t.Fatal(err)
	}
	payload := []map[string]any{
		wpPayload(itemsList[3].ItemCode, 0, "不符合", "访谈发现未建立分类分级制度"),
		wpPayload(itemsList[4].ItemCode, 0, "符合", "已建立"),
	}
	if err := svc.Interviews.SaveResultsJSON(admin.ID, pid, mustJSON(t, payload), ""); err != nil {
		t.Fatalf("save interview: %v", err)
	}

	// ---- 源2：文档查验（tech_check_results confirmed，findings 2 条）----
	techFindingsJSON := mustJSON(t, []map[string]any{
		{"item": "DB-A-01", "verdict": "fail", "detail": "生产库未启用透明加密"},
		{"item": "DB-B-02", "verdict": "partial", "detail": "审计日志保留期不足 6 个月"},
	})
	techRepo := repositories.NewTechCheckRepo(svc.DB)
	tcID, err := techRepo.SaveTechCheckResult(pid, "baseline_mysql", "config",
		"my.ini", "", "MySQL基线", "v1", "MySQL 基线核查", "", techFindingsJSON, "", admin.ID)
	if err != nil {
		t.Fatalf("save tech result: %v", err)
	}
	if err := svc.TechChecks.Review(admin.ID, tcID, "confirmed", "127.0.0.1"); err != nil {
		t.Fatalf("confirm tech: %v", err)
	}

	// ---- 源3：安全核查（补漏存量：confirmed + risk_id 空 + fail）----
	evRepo := repositories.NewEvidenceImportRepo(svc.DB)
	importID, err := evRepo.CreateImport(pid, "弱口令扫描", "1.0", "hydra", "1.0",
		"", "", "", admin.ID)
	if err != nil {
		t.Fatalf("create import: %v", err)
	}
	evID, err := evRepo.InsertFinding(&repositories.FindingRow{
		ImportID: importID, ProjectID: pid, RuleID: "WP-001", Category: "weak_password",
		ItemCode: "OS-A-01", Verdict: "fail", SeverityHint: "high",
		SummaryText: "主机存在弱口令账户", DetailText: "admin/123456", TargetJSON: `["主机A"]`,
	})
	if err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	// 资产发现（category=asset）——不应生成
	if _, err := evRepo.InsertFinding(&repositories.FindingRow{
		ImportID: importID, ProjectID: pid, RuleID: "AS-001", Category: "asset",
		Verdict: "info", SummaryText: "发现资产 MySQL 服务", TargetJSON: `["db01"]`,
	}); err != nil {
		t.Fatalf("insert asset finding: %v", err)
	}
	if err := evRepo.SetFindingReview(evID, "confirmed", admin.ID); err != nil {
		t.Fatalf("confirm finding: %v", err)
	}

	// ---- 执行统一生成 ----
	res, err := svc.Risks.GenerateFromAllSources(admin.ID, pid, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if res["interview"].(int) != 1 {
		t.Fatalf("interview generated = %v (want 1：仅不符合生成)", res["interview"])
	}
	if res["tech_check"].(int) != 2 {
		t.Fatalf("tech_check generated = %v (want 2)", res["tech_check"])
	}
	if res["evidence"].(int) != 1 {
		t.Fatalf("evidence generated = %v (want 1，asset 跳过)", res["evidence"])
	}

	risks, err := svc.Risks.List(pid, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(risks) != 4 {
		t.Fatalf("risks total = %d (want 4)", len(risks))
	}

	// 断言源标识与维度映射
	seenTech, seenEv := 0, 0
	for _, r := range risks {
		switch {
		case strings.HasPrefix(r.RiskSource, "技术核查发现 tech:"):
			seenTech++
			if r.RiskDimension != "数据安全技术" {
				t.Fatalf("tech dimension = %q", r.RiskDimension)
			}
		case strings.HasPrefix(r.RiskSource, "安全核查发现 ev:"):
			seenEv++
			if r.RiskDimension != "数据安全技术" || r.RiskCategory != "WEAK_PASSWORD" {
				t.Fatalf("ev mapping = %q / %q", r.RiskDimension, r.RiskCategory)
			}
			if r.AffectedAssets != `["主机A"]` || r.CurrentMeasures != "high" {
				t.Fatalf("ev assets=%q severity=%q", r.AffectedAssets, r.CurrentMeasures)
			}
		}
	}
	if seenTech != 2 || seenEv != 1 {
		t.Fatalf("seen tech=%d ev=%d", seenTech, seenEv)
	}

	// LinkRisk 补漏闭环：finding risk_id 已回填
	linked, err := evRepo.GetFinding(evID)
	if err != nil {
		t.Fatal(err)
	}
	if linked.RiskID == 0 {
		t.Fatal("LinkRisk 未回填 risk_id")
	}

	// ---- 幂等：二次生成全部跳过，总数不变 ----
	res2, err := svc.Risks.GenerateFromAllSources(admin.ID, pid, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	total2 := res2["interview"].(int) + res2["tech_check"].(int) + res2["evidence"].(int)
	if total2 != 0 {
		t.Fatalf("second run generated %d (want 0)", total2)
	}
	risks2, _ := svc.Risks.List(pid, "")
	if len(risks2) != 4 {
		t.Fatalf("count changed: 4 → %d", len(risks2))
	}

	// ---- 审计留痕 ----
	logs, _, err := svc.Audits.Query(repositories.QueryLogQuery{UserID: admin.ID, Keyword: "三源风险生成", Page: 1, PageSize: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) == 0 {
		t.Fatal("audit log missing")
	}
}
