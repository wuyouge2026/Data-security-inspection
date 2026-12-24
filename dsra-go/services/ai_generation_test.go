package services

// ai_generation_test.go —— L1 处置建议生成 + L2 风险描述规范化（降级路径 E2E）：
// DSRA_LLM_SKIP_REAL=1（sidecar 不启动）→ T4 返回风险源模板建议、T5 保持原文，
// 全链路（审计/不入库语义）断言。真模型路径由 Ollama 环境冒烟（人工评审）。

import (
	"strings"
	"testing"

	"dsra-go/models"
	"dsra-go/repositories"
)

func aiTestRisks(t *testing.T, svc *Services, admin *models.User, pid int64) []int64 {
	t.Helper()
	descs := []string{
		"存在特权账户、关键数据处理岗位未设立双人双岗风险",
		"存在数据安全制度缺失或不完善风险",
	}
	var ids []int64
	for i, d := range descs {
		id, err := svc.Risks.Identify(admin.ID, &models.Risk{
			ProjectID: pid, RiskDimension: "数据安全管理",
			RiskCategory: "AI 生成测试", RiskDescription: d,
		}, "")
		if err != nil {
			t.Fatalf("identify %d: %v", i, err)
		}
		ids = append(ids, id)
	}
	return ids
}

func TestGenerateDisposalSuggestionFlow(t *testing.T) {
	t.Setenv("DSRA_NLP_SKIP_REAL", "1")
	t.Setenv("DSRA_LLM_SKIP_REAL", "1")
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "处置建议生成验证项目")
	ids := aiTestRisks(t, svc, admin, pid)

	adv, err := svc.Risks.GenerateDisposalSuggestion(admin.ID, ids[0], "127.0.0.1")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if adv.Method != "template" {
		t.Fatalf("method = %s (SKIP 应为 template)", adv.Method)
	}
	if strings.TrimSpace(adv.Suggestion) == "" {
		t.Fatal("template 建议为空")
	}
	if adv.Reason == "" || !strings.Contains(adv.Reason, "模板") {
		t.Fatalf("reason = %q", adv.Reason)
	}
	// 不入库断言：处置表仍为空
	if _, err := svc.Risks.GetDisposal(ids[0]); err == nil {
		t.Fatal("处置建议不应直接入库（须评估员确认保存）")
	}
	// 审计
	logs, _, err := svc.Audits.Query(repositories.QueryLogQuery{UserID: admin.ID, Keyword: "处置建议生成", Page: 1, PageSize: 5})
	if err != nil || len(logs) == 0 {
		t.Fatalf("audit logs = %d, err=%v", len(logs), err)
	}
}

func TestRewriteRiskDescriptionsFlow(t *testing.T) {
	t.Setenv("DSRA_NLP_SKIP_REAL", "1")
	t.Setenv("DSRA_LLM_SKIP_REAL", "1")
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "描述规范化验证项目")
	ids := aiTestRisks(t, svc, admin, pid)

	// 改写对照（降级 → 保持原文 + method=keep）
	items, err := svc.Risks.RewriteRiskDescriptions(admin.ID, ids, "127.0.0.1")
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %d", len(items))
	}
	for i, it := range items {
		if it.Method != "keep" {
			t.Fatalf("item %d method = %s (SKIP 应为 keep)", i, it.Method)
		}
		if it.Rewritten != it.Original {
			t.Fatalf("item %d 降级应保持原文", i)
		}
	}

	// 应用改写（评估员确认路径）：修改后描述更新 + 审计
	newText := "由于数据安全管理制度尚未建立且缺乏定期审核机制，内部人员可能违规操作数据，导致数据安全管控失效和合规风险。"
	if err := svc.Risks.ApplyRiskRewrite(admin.ID, ids[1], newText, "127.0.0.1"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	r, _ := svc.Risks.List(pid, "")
	var updated *models.Risk
	for _, x := range r {
		if x.ID == ids[1] {
			updated = x
		}
	}
	if updated == nil || updated.RiskDescription != newText {
		t.Fatalf("描述未更新")
	}
	// 相同文本应用应报错
	if err := svc.Risks.ApplyRiskRewrite(admin.ID, ids[1], newText, "127.0.0.1"); err == nil {
		t.Fatal("相同文本应报错")
	}
	// 审计
	logs, _, _ := svc.Audits.Query(repositories.QueryLogQuery{UserID: admin.ID, Keyword: "AI 改写", Page: 1, PageSize: 5})
	if len(logs) == 0 {
		t.Fatal("审计缺 AI 改写应用记录")
	}
}
