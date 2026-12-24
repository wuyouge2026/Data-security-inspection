package services

// analyze_batch_test.go —— 大类批量评定（用户需求项）端到端验证：
// AnalyzeBatch(ids, hazard, likelihood) → 逐条 UPSERT + 明细返回 + 汇总审计。

import (
	"strings"
	"testing"

	"dsra-go/models"
	"dsra-go/repositories"
)

func TestAnalyzeBatchFlow(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "批量评定验证项目")

	// 造 3 条风险（复用 Identify 确保 CreatedBy 归属）
	var ids []int64
	for i := 0; i < 3; i++ {
		id, err := svc.Risks.Identify(admin.ID, &models.Risk{
			ProjectID:       pid,
			RiskDimension:   "数据安全管理",
			RiskCategory:    "批量评定测试",
			RiskDescription: "批量评定测试风险条款",
		}, "")
		if err != nil {
			t.Fatalf("identify %d: %v", i, err)
		}
		ids = append(ids, id)
	}

	// 批量评定：危害 高(4) × 可能性 中(2) → 8/medium
	out, err := svc.Risks.AnalyzeBatch(admin.ID, ids, 4, 2, "127.0.0.1")
	if err != nil {
		t.Fatalf("batch analyze: %v", err)
	}
	if len(out) != 3 {
		t.Fatalf("outcomes = %d (want 3)", len(out))
	}
	for _, o := range out {
		if o.Score != 8 || o.Level != "medium" {
			t.Fatalf("outcome %+v (want 8/medium)", o)
		}
		if o.StandardLevel == "" || o.HazardName == "" || o.LikelihoodName == "" {
			t.Fatalf("outcome fields incomplete: %+v", o)
		}
	}

	// risk_analysis 表 3 条
	analyses, err := svc.Risks.ListAnalysis(pid)
	if err != nil {
		t.Fatal(err)
	}
	if len(analyses) != 3 {
		t.Fatalf("analysis rows = %d (want 3)", len(analyses))
	}

	// 重复批量评定（同 ID 覆盖 UPSERT：4×2 → 3×1）
	if _, err := svc.Risks.AnalyzeBatch(admin.ID, ids[:2], 3, 1, "127.0.0.1"); err != nil {
		t.Fatalf("re-batch: %v", err)
	}
	analyses2, _ := svc.Risks.ListAnalysis(pid)
	if len(analyses2) != 3 {
		t.Fatalf("rows changed after upsert: %d", len(analyses2))
	}

	// 边界：空列表 / 越界参数
	if _, err := svc.Risks.AnalyzeBatch(admin.ID, nil, 3, 2, ""); err == nil {
		t.Fatal("empty ids should error")
	}
	if _, err := svc.Risks.AnalyzeBatch(admin.ID, ids, 9, 2, ""); err == nil {
		t.Fatal("hazard=9 should error")
	}

	// 汇总审计（两条批量评定记录）
	logs, _, err := svc.Audits.Query(repositories.QueryLogQuery{UserID: admin.ID, Keyword: "批量评定", Page: 1, PageSize: 20})
	if err != nil || len(logs) < 2 {
		t.Fatalf("audit logs = %d, err=%v (want >=2)", len(logs), err)
	}
	if !strings.Contains(logs[0].OperationContent, "批量评定") {
		t.Fatalf("audit content = %s", logs[0].OperationContent)
	}
}
