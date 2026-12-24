package services

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"dsra-go/core"
	"dsra-go/models"
	"dsra-go/repositories"
)

// TestServicesEndToEnd P3 服务层端到端回归：
// 登录 → 项目 → 团队 → 访谈 → 证据 → 风险识别/分析/处置 → 技术核查 → 复核 → 审计。
func TestServicesEndToEnd(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DSRA_RULES_DIR", "../../rules") // 技术核查规则目录（dsra_software/rules，相对 services/）
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令（审计修复 #4 后默认随机）
	db, err := core.MustOpen(filepath.Join(dir, "e2e.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	svc := New(db)
	if err := svc.Bootstrap(dir); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// ---- 认证 ----
	if _, err := svc.Auth.Login("admin", "wrong-password", "127.0.0.1"); err == nil {
		t.Fatal("wrong password should fail")
	}
	admin, err := svc.Auth.Login("admin", "admin123", "127.0.0.1")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	// 口令复杂度策略
	if err := svc.Auth.ChangePassword(admin.ID, "admin123", "short", "127.0.0.1"); err == nil {
		t.Error("weak password should be rejected")
	}
	if err := svc.Auth.ChangePassword(admin.ID, "admin123", "NewPass@2026", "127.0.0.1"); err != nil {
		t.Fatalf("change password: %v", err)
	}
	if _, err := svc.Auth.Login("admin", "NewPass@2026", "127.0.0.1"); err != nil {
		t.Fatalf("login with new password: %v", err)
	}

	// ---- 项目与团队 ----
	pid, err := svc.Projects.Create(admin.ID, "端到端项目", "测试单位", "127.0.0.1")
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	if _, err := svc.Projects.AddTeamMember(admin.ID, &models.AssessmentTeamMember{
		ProjectID: pid, Name: "评估员甲", Role: "组长", TaskAllocation: "访谈+分析",
	}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	team, err := svc.Projects.ListTeamMembers(pid)
	if err != nil || len(team) != 1 {
		t.Fatalf("team = %d (err=%v), want 1", len(team), err)
	}

	// ---- 调研访谈 ----
	if err := svc.Interviews.EnsureItemsLoaded(); err != nil {
		t.Fatal(err)
	}
	items, err := svc.Interviews.LoadItems("")
	if err != nil || len(items) < 169 {
		t.Fatalf("items = %d (err=%v), want >= 169", len(items), err)
	}
	err = svc.Interviews.SaveResults(admin.ID, pid, []models.InterviewResult{
		{ItemCode: "1-1-1-001", TargetType: "企业", Result: "部分符合", Notes: "制度已建未落地"},
		{ItemCode: "1-1-1-002", TargetType: "企业", Result: "符合"},
		{ItemCode: "3-2-1-001", TargetType: "企业", Result: "不符合", Notes: "未启用口令复杂度"},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("save results: %v", err)
	}
	results, _ := svc.Interviews.GetResults(pid)
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3", len(results))
	}

	// ---- 证据材料（AES-256 加密落盘 + 明文回读）----
	src := filepath.Join(dir, "样本.txt")
	plain := "佐证材料内容：身份证 110105194912310021（样例）"
	if err := writeFile(src, plain); err != nil {
		t.Fatal(err)
	}
	resultID := results[0].ID
	ev, err := svc.Evidence.AddEvidence(admin.ID, pid, resultID, src, "127.0.0.1")
	if err != nil {
		t.Fatalf("add evidence: %v", err)
	}
	if !strings.HasSuffix(strings.ToLower(ev.FilePath), ".txt") {
		t.Errorf("evidence file name preserved: %s", ev.FilePath)
	}
	evs, _ := svc.Evidence.ListByResult(resultID)
	if len(evs) != 1 {
		t.Fatalf("evidence list = %d, want 1", len(evs))
	}
	plainBack, err := svc.Evidence.ReadDecrypted(evs[0])
	if err != nil || string(plainBack) != plain {
		t.Fatalf("decrypted mismatch (err=%v): %q", err, plainBack)
	}

	// ---- 风险识别 / 分析 / 处置 ----
	r1, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全管理", RiskCategory: "制度缺失",
		RiskDescription: "数据分类分级制度未建立", RiskSource: "访谈",
	}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全技术", RiskCategory: "口令策略",
		RiskDescription: "口令复杂度未启用", RiskSource: "技术核查",
	}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	risks, _ := svc.Risks.List(pid, "数据安全技术")
	if len(risks) != 1 {
		t.Fatalf("dimension filter = %d, want 1", len(risks))
	}
	out1, err := svc.Risks.Analyze(admin.ID, r1, 5, 3, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if out1.Score != 15 || out1.Level != "high" || out1.StandardLevel != "重大" {
		t.Errorf("analysis1 = %+v, want score=15 high 重大", out1)
	}
	out2, err := svc.Risks.Analyze(admin.ID, r2, 2, 1, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if out2.Score != 2 || out2.Level != "low" || out2.StandardLevel != "轻微" {
		t.Errorf("analysis2 = %+v, want score=2 low 轻微", out2)
	}
	stored, _ := svc.Risks.GetAnalysis(r1)
	if stored.RiskLevel != "high" || stored.HazardLevel != 5 {
		t.Errorf("stored analysis = %+v", stored)
	}
	if err := svc.Risks.SaveDisposal(admin.ID, &models.RiskDisposal{
		RiskID: r1, DisposalMeasures: "限期建立数据分类分级制度", Priority: "高",
		ResponsiblePerson: "评估员甲", Deadline: "2026-12-31",
	}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	d, err := svc.Risks.GetDisposal(r1)
	if err != nil || d.CompletionStatus != "pending" || d.Priority != "高" {
		t.Fatalf("disposal = %+v (err=%v)", d, err)
	}

	// ---- 技术核查（Python 规则库复用）→ 复核闭环 ----
	tcFile := filepath.Join("..", "testdata", "golden", "tc_mysql.cnf")
	tc, err := svc.TechChecks.RunFile(admin.ID, pid, tcFile, "127.0.0.1")
	if err != nil {
		t.Fatalf("tech check: %v", err)
	}

	if tc.CheckType != "config_baseline" || tc.ReviewStatus != "pending_review" {
		t.Errorf("tech check = %s / %s", tc.CheckType, tc.ReviewStatus)
	}
	var storedFindings []map[string]any
	if err := json.Unmarshal([]byte(tc.Findings), &storedFindings); err != nil {
		t.Fatalf("stored findings json: %v", err)
	}
	if len(storedFindings) != 8 {
		t.Errorf("findings stored = %d, want 8", len(storedFindings))
	}
	// 复核前不可作为评估依据（状态即门槛），确认后生效
	if err := svc.TechChecks.Review(admin.ID, tc.ID, "confirmed", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	got, _ := svc.TechChecks.Get(tc.ID)
	if got.ReviewStatus != "confirmed" || got.ReviewedBy != admin.ID {
		t.Errorf("review status = %s by %d", got.ReviewStatus, got.ReviewedBy)
	}
	if err := svc.TechChecks.Review(admin.ID, tc.ID, "bogus", "127.0.0.1"); err == nil {
		t.Error("bogus review status should fail")
	}

	// ---- 审计（操作留痕贯穿全流程）----
	logs, total, err := svc.Audits.Query(repositories.QueryLogQuery{Page: 1, PageSize: 500})
	if err != nil {
		t.Fatal(err)
	}
	if total < 10 {
		t.Errorf("audit entries = %d, want >= 10（全流程留痕）", total)
	}
	foundLogin := false
	for _, l := range logs {
		if l.OperationType == "登录" && strings.Contains(l.OperationContent, "admin") {
			foundLogin = true
		}
	}
	if !foundLogin {
		t.Error("login audit entry missing")
	}
}

func writeFile(path, content string) error {
	return osWriteFile(path, []byte(content))
}
