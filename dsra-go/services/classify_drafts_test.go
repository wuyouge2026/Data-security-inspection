package services

// classify_drafts_test.go —— 分类分级台账链路（功能测试补充：新页面后端覆盖）：
// 推荐定级落草稿（含 NLP 增强口径）→ 台账列表 → 确认 → 删除草稿。

import (
	"strings"
	"testing"
)

func TestClassificationDraftFlow(t *testing.T) {
	t.Setenv("DSRA_NLP_SKIP_REAL", "1") // NLP 降级（规则口径）
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "分类分级链路验证项目")

	// 模板存在
	tpls, err := svc.Classify.ListTemplates()
	if err != nil || len(tpls) == 0 {
		t.Fatalf("templates = %d, err=%v", len(tpls), err)
	}
	tplID := tpls[0].ID

	// 智能推荐定级（含推荐明细返回）
	res, err := svc.Classify.SaveClassificationDraftWithRec(admin.ID, pid, tplID, "客户信息表", "个人信息", map[string]int{}, "")
	if err != nil {
		t.Fatalf("draft rec: %v", err)
	}
	if res.Level == "" || res.Confidence == "" {
		t.Fatalf("推荐结果不完整: %+v", res)
	}

	// 台账列表（草稿状态）
	drafts, err := svc.Classify.ListClassificationDrafts(pid)
	if err != nil || len(drafts) != 1 {
		t.Fatalf("drafts = %d, err=%v", len(drafts), err)
	}
	if drafts[0]["status"] != "pending_review" {
		t.Fatalf("status = %v", drafts[0]["status"])
	}

	// 确认
	if err := svc.Classify.ConfirmClassification(admin.ID, pid, res.ID, ""); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	drafts2, _ := svc.Classify.ListClassificationDrafts(pid)
	if drafts2[0]["status"] != "confirmed" {
		t.Fatalf("确认后 status = %v", drafts2[0]["status"])
	}

	// 新草稿删除（未确认可删）
	res2, _ := svc.Classify.SaveClassificationDraftWithRec(admin.ID, pid, tplID, "临时数据项", "", map[string]int{}, "")
	if err := svc.Classify.DeleteClassificationDraft(admin.ID, pid, res2.ID, ""); err != nil {
		t.Fatalf("delete draft: %v", err)
	}
	drafts3, _ := svc.Classify.ListClassificationDrafts(pid)
	if len(drafts3) != 1 {
		t.Fatalf("删除后 drafts = %d (want 1)", len(drafts3))
	}

	// 一致性校验可运行（无访谈结论 → 无发现）
	findings, err := svc.Classify.ConsistencyCheck(pid)
	if err != nil {
		t.Fatalf("consistency: %v", err)
	}
	if findings == nil {
		t.Fatal("一致性校验应返回空切片而非 nil")
	}
	_ = strings.TrimSpace("")
}
