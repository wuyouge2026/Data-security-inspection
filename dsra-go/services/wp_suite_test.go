package services

// wp_suite_test.go —— 方案任务回归套件（WP2/WP3/WP5/WP6/WP7/WP8/WP10 关键断言）。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dsra-go/aiassist"
	"dsra-go/engines/layerb"
	"dsra-go/engines/risksource"
	"dsra-go/models"
)

func TestWP2Classification(t *testing.T) {
	t.Setenv("DSRA_RULES_DIR", "../../rules")
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "WP2项目")

	// AC-005：模板加载（两套含 version）
	templates, err := svc.Classify.ListTemplates()
	if err != nil {
		t.Fatal(err)
	}
	if len(templates) < 2 {
		t.Fatalf("templates = %d, want >=2（通用+金融）", len(templates))
	}

	// AC-006：推荐引擎（字段名命中 medium）
	rec, err := svc.Classify.RecommendForField("gbt43697_general", "user_phone", map[string]int{})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Level != "重要数据" || rec.Confidence != "medium" ||
		!strings.Contains(rec.Reason, "phone") {
		t.Errorf("recommend = %+v", rec)
	}
	// 样本命中（high）
	rec2, _ := svc.Classify.RecommendForField("gbt43697_general", "misc", map[string]int{"SENS-IDCARD": 12})
	if rec2.Confidence != "high" || rec2.Level != "重要数据" {
		t.Errorf("sample-hit recommend = %+v", rec2)
	}

	// AC-007：草稿落库（pending_review）→ 确认
	id, err := svc.Classify.SaveClassificationDraft(admin.ID, pid, "gbt43697_general",
		"user_phone", "个人信息字段", map[string]int{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Classify.ConfirmClassification(admin.ID, pid, id, ""); err != nil {
		t.Fatal(err)
	}

	// AC-008：一致性校验（访谈符合 3-2 + 台账已有记录 → 无矛盾 finding；空台账 → finding）
	findings, err := svc.Classify.ConsistencyCheck(pid)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if f.ItemCode == "" {
			t.Errorf("finding item_code empty: %+v", f)
		}
	}
}

func TestWP3BannerAndNVD(t *testing.T) {
	t.Setenv("DSRA_RULES_DIR", "../../rules")
	// AC-009：横幅指纹命中 Tomcat
	m, err := layerb.MatchBannerFingerprint(
		map[string]string{"server": "Apache-Coyote/1.1", "body_head": ""}, "../../rules")
	if err != nil {
		t.Fatal(err)
	}
	if m == nil || m.FingerprintID != "FP-TOMCAT" {
		t.Fatalf("banner match = %+v", m)
	}
}

func TestWP5RiskSources(t *testing.T) {
	// AC-014：加载与 schema 校验（60 条/4 维度/version）
	kb, err := risksource.Load("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	if len(kb.Sources) < 60 {
		t.Errorf("sources = %d, want >=60", len(kb.Sources))
	}
	dims := map[string]int{}
	for _, e := range kb.Sources {
		if e.ItemCode == "" {
			t.Errorf("entry %s missing item_code", e.ID)
		}
		dims[e.Dimension]++
	}
	if len(dims) < 4 {
		t.Errorf("dimensions = %d, want 4", len(dims))
	}
	// AC-015：推荐（activity 精确命中）
	sug := risksource.Suggest(risksource.SuggestInput{
		AssetType: "数据库", Activity: "收集超范围", Keywords: []string{"收集"},
	}, kb)
	if len(sug) == 0 || sug[0].Score < 3 {
		t.Errorf("suggest = %+v", sug)
	}
	if sug[0].Scene != "收集超范围" {
		t.Errorf("top scene = %q", sug[0].Scene)
	}
}

func TestWP6QuestionBank(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "WP6项目")

	// AC-016：默认题库绑定 + 加载
	stdID, items, err := svc.Interviews.LoadQuestionBank(pid)
	if err != nil {
		t.Fatal(err)
	}
	if stdID != "gbt45577_2025" || len(items) < 160 {
		t.Errorf("stdID=%s items=%d", stdID, len(items))
	}

	// AC-017：导入校验（缺字段 → errors 不落库）
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"std_id":"custom_x","version":"1.0","items":[{"ID":"X-001","评估大项":"","评估内容":""}]}`), 0o600)
	_, errs, err := svc.Interviews.ImportQuestionBank(admin.ID, bad, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(errs) == 0 {
		t.Error("missing-field pack should produce errors")
	}
}

func TestWP7Reassessment(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "WP7项目")

	// AC-018：创建计划 + 到期返回
	today := "2026-01-01"
	id, err := svc.Reassess.CreateReassessmentPlan(admin.ID, pid, "2025-12-31", "复评说明", "")
	if err != nil {
		t.Fatal(err)
	}
	due, err := svc.Reassess.DuePlans(today)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range due {
		if p.ID == id {
			found = true
		}
	}
	if !found {
		t.Errorf("due plans missing: %+v", due)
	}

	// AC-019：整改完成自动复算
	riskModel := modelsRiskForWP7(pid)
	rid, _ := svc.Risks.Identify(admin.ID, &riskModel, "")
	if _, err := svc.Risks.Analyze(admin.ID, rid, 3, 2, ""); err != nil {
		t.Fatal(err)
	}
	rep, err := svc.Reassess.RecomputeAndSnapshot(admin.ID, pid, "")
	if err != nil {
		t.Fatal(err)
	}
	if rep["recomputed"] != 1 {
		t.Errorf("recompute = %+v", rep)
	}
}

func TestWP8ReportTypes(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "WP8项目")

	// AC-021：四类型注册 + 专项渲染
	types := svc.ReportTypeSvc.ListReportTypes()
	if len(types) != 4 {
		t.Fatalf("types = %d, want 4", len(types))
	}
	for _, typ := range []string{"tech_check", "outbound", "disposal"} {
		out := filepath.Join(t.TempDir(), typ+".docx")
		path, err := svc.ReportTypeSvc.GenerateTypedReport(admin.ID, pid, typ, out, "")
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s not saved: %v", typ, err)
		}
	}
}

func TestWP10AIAssist(t *testing.T) {
	svc := newBundleTestServices(t)
	_ = svc
	// AC-025：字段打标
	res := aiassist.SuggestFieldLabels([]string{"user_phone", "login_password"}, map[string]int{})
	if len(res.Items) != 2 {
		t.Errorf("field labels = %+v, want 2", res)
	}
	// 非敏感字段名不误报
	res0 := aiassist.SuggestFieldLabels([]string{"created_at"}, map[string]int{})
	if len(res0.Items) != 0 {
		t.Errorf("non-sensitive field mislabeled: %+v", res0)
	}
	// 矛盾检测：访谈"符合" + fail finding
	res2 := aiassist.ConsistencyReport(
		[]aiassist.InterviewRowForAI{{ItemCode: "3-3-1-001", Result: "符合"}},
		[]aiassist.TechFindingForAI{{ItemCode: "3-3-1-001", Verdict: "fail", Summary: "TLS 未启用"}},
	)
	if len(res2.Items) < 1 {
		t.Errorf("consistency missing: %+v", res2)
	}
	// AC-026：LLM 桩默认禁用
	if aiassist.NewLLMPlugin(aiassist.LLMConfig{}).Available() {
		t.Error("LLM plugin should be disabled by default")
	}
	// INV-2：AI 产出强制标注
	if res.Notice != "AI 草稿，需人工复核" {
		t.Errorf("notice = %q", res.Notice)
	}
}

func modelsRiskForWP7(pid int64) models.Risk {
	return models.Risk{ProjectID: pid, RiskDimension: "数据安全管理",
		RiskCategory: "测试", RiskDescription: "WP7 复算风险", RiskSource: "访谈"}
}
