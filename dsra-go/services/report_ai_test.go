package services

// report_ai_test.go —— M2 L3/L6 报告素材生成（降级路径 E2E）：
// SKIP 环境 → method=unavailable + 降级提示文本；数据源聚合断言。
// 真模型路径由 cmd_smoke 或 Ollama 环境冒烟（人工评审）。

import (
	"strings"
	"testing"

	"dsra-go/models"
)

func m2Seed(t *testing.T, svc *Services, admin *models.User, pid int64) {
	t.Helper()
	// 3 条风险 + 全部评定
	for i, d := range []string{"存在特权账户风险", "存在数据安全制度缺失风险", "存在人员培训缺失风险"} {
		id, err := svc.Risks.Identify(admin.ID, &models.Risk{
			ProjectID: pid, RiskDimension: "数据安全管理",
			RiskCategory: "M2 测试", RiskDescription: d,
		}, "")
		if err != nil {
			t.Fatalf("identify %d: %v", i, err)
		}
		if _, err := svc.Risks.Analyze(admin.ID, id, 3, 2, ""); err != nil {
			t.Fatalf("analyze %d: %v", i, err)
		}
	}
	// 1 条 confirmed 技术核查
	techRepo := techRepoForTest(svc)
	tf := mustJSON2(t, []map[string]any{{"item": "DB-A-01", "verdict": "fail"}})
	tid, err := techRepo.SaveTechCheckResult(pid, "baseline_mysql", "config", "my.ini", "", "", "", "MySQL 基线核查", "", tf, "", admin.ID)
	if err != nil {
		t.Fatalf("save tech: %v", err)
	}
	if err := svc.TechChecks.Review(admin.ID, tid, "confirmed", ""); err != nil {
		t.Fatalf("confirm tech: %v", err)
	}
}

func TestReportAIDegradedFlow(t *testing.T) {
	t.Setenv("DSRA_NLP_SKIP_REAL", "1")
	t.Setenv("DSRA_LLM_SKIP_REAL", "1")
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "M2 报告素材验证项目")
	m2Seed(t, svc, admin, pid)

	// L3 降级：unavailable + 统计摘要
	out, err := svc.Risks.GenerateRiskNarrative(admin.ID, pid, "")
	if err != nil {
		t.Fatalf("narrative: %v", err)
	}
	if out.Method != "unavailable" {
		t.Fatalf("method = %s (SKIP 应为 unavailable)", out.Method)
	}
	if !strings.Contains(out.Text, "已评定 3 条") {
		t.Fatalf("统计摘要缺失: %s", out.Stats)
	}
	if !strings.Contains(out.Stats, "等级分布") {
		t.Fatalf("stats = %s", out.Stats)
	}

	// L6 降级：unavailable + 发现清单
	sum, err := svc.Risks.GenerateFindingsSummary(admin.ID, pid, "")
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if sum.Method != "unavailable" {
		t.Fatalf("method = %s", sum.Method)
	}
	if !strings.Contains(sum.Stats, "技术核查确认 1 项") {
		t.Fatalf("stats = %s", sum.Stats)
	}

	// L6 无发现时报错
	pid2 := mustCreateProject(t, svc, admin.ID, "M2 空发现项目")
	if _, err := svc.Risks.GenerateFindingsSummary(admin.ID, pid2, ""); err == nil {
		t.Fatal("空发现项目应报错")
	}
}
