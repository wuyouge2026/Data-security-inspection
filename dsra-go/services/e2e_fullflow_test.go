package services

// e2e_fullflow_test.go —— 全流程端到端测试：
// 在全新数据库上顺序执行 GB/T 45577 完整评估闭环，每步断言：
// 初始化 → 登录 → 建项目 → 团队 → 基础信息 → 分类分级 → 调研访谈(169项+佐证)
// → 技术核查 → 证据导入 → 风险识别(手工+访谈+全来源) → 风险分析(单条+批量)
// → 风险处置+复评 → 报告三格式 → 审计(条数/哈希链/CSV) → 统计一致性 → 备份校验。

import (
	"os"
	"path/filepath"
	"testing"

	"dsra-go/models"
	"dsra-go/repositories"
)

func TestE2EFullWorkflow(t *testing.T) {
	svc := newBundleTestServices(t)
	dir := t.TempDir()
	if err := svc.Bootstrap(dir); err != nil {
		t.Fatal(err)
	}
	admin := loginAdmin(t, svc)

	// ① 初始化断言
	items, err := svc.Interviews.LoadItems("")
	if err != nil || len(items) != 169 {
		t.Fatalf("bootstrap items = %d err=%v, want 169", len(items), err)
	}

	// ② 创建项目 + 团队成员
	pid := mustCreateProject(t, svc, admin.ID, "全流程演示项目")
	if _, err := svc.Projects.AddTeamMember(admin.ID, &models.AssessmentTeamMember{
		ProjectID: pid, Name: "李四", Department: "安全部", Position: "评估师", Role: "组长",
	}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	members, _ := svc.Projects.ListTeamMembers(pid)
	if len(members) != 1 {
		t.Fatalf("team = %d, want 1", len(members))
	}

	// ③ 基础信息（含 DATE 回读回归）
	if err := svc.Projects.UpdateBasicInfo(admin.ID, &models.Project{
		ID: pid, AssessmentStartDate: "2026-01-15", AssessmentEndDate: "2026-02-20",
		AssessmentScope: "全流程测试范围",
	}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	p, err := svc.Projects.Get(pid)
	if err != nil {
		t.Fatal(err)
	}
	if p.AssessmentStartDate != "2026-01-15" || p.AssessmentEndDate != "2026-02-20" {
		t.Fatalf("basic info dates corrupted: %q ~ %q", p.AssessmentStartDate, p.AssessmentEndDate)
	}

	// ④ 分类分级：模板 → 草稿 → 确认
	templates, err := svc.Classify.ListTemplates()
	if err != nil || len(templates) == 0 {
		t.Fatalf("templates: %v (n=%d)", err, len(templates))
	}
	tplID := templates[0].ID
	draftID, err := svc.Classify.SaveClassificationDraft(admin.ID, pid, tplID,
		"客户信息系统", "业务系统", map[string]int{"客户": 3}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	drafts, _ := svc.Classify.ListClassificationDrafts(pid)
	if len(drafts) != 1 {
		t.Fatalf("drafts = %d, want 1", len(drafts))
	}
	if err := svc.Classify.ConfirmClassification(admin.ID, pid, draftID, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// ⑤ 调研访谈：169 项全判定 + 批量保存（原子）
	results := make([]models.InterviewResult, 0, len(items))
	verdicts := []string{"符合", "部分符合", "不符合", "不适用"}
	for i, it := range items {
		results = append(results, models.InterviewResult{
			ItemID: it.ID, TargetType: "企业", Result: verdicts[i%4],
		})
	}
	if err := svc.Interviews.SaveResults(admin.ID, pid, results, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	saved, _ := svc.Interviews.GetResults(pid)
	if len(saved) != len(items) {
		t.Fatalf("interview results = %d, want %d", len(saved), len(items))
	}

	// ⑤b 佐证材料：为首个不符合项上传 + 加密回读
	firstBad := findResultItem(t, svc, pid, "不符合")
	if firstBad == nil {
		t.Fatal("no 不符合 interview result")
	}
	src := filepath.Join(dir, "evidence_probe.txt")
	if err := os.WriteFile(src, []byte("全流程测试佐证内容"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, err := svc.Evidence.AddEvidence(admin.ID, pid, firstBad.ID, src, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := svc.Evidence.ReadDecrypted(ev)
	if err != nil || string(plain) != "全流程测试佐证内容" {
		t.Fatalf("evidence roundtrip: %v %q", err, plain)
	}

	// ⑥ 技术核查：真实取证文件 → 草稿入库
	fix := filepath.Join("..", "testdata", "golden", "tc_win_accounts.csv")
	if _, err := os.Stat(fix); err == nil {
		if _, err := svc.TechChecks.RunFile(admin.ID, pid, fix, "127.0.0.1"); err != nil {
			t.Fatalf("tech check run: %v", err)
		}
		tcList, _ := svc.TechChecks.List(pid)
		if len(tcList) == 0 {
			t.Error("tech check results missing")
		}
	} else {
		t.Log("golden fixture missing, skip tech check step")
	}

	// ⑦ 证据导入（工具交换 JSON）→ 草稿 → 确认生成风险
	bundleJSON := `{
	  "schema_version": "1.0",
	  "producer": {"product": "e2e-tool", "version": "1.0"},
	  "generated_at": "2026-12-25 10:00:00",
	  "findings": [
	    {"finding_id": "F-1", "category": "weak_password", "rule_id": "W-1",
	     "verdict": "fail", "evidence_summary": "存在弱口令账户"}
	  ]
	}`
	impPath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(impPath, []byte(bundleJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EvidenceImports.ImportFile(admin.ID, pid, impPath, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// ⑧ 风险识别：手工 ×2 + 从访谈生成（不符合项）+ 全来源生成
	rid1, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全管理", RiskCategory: "管理制度",
		RiskDescription: "数据安全管理制度缺失或不完善", RiskSource: "访谈",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	rid2, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全技术", RiskCategory: "身份鉴别",
		RiskDescription: "生产数据库存在弱口令账户", RiskSource: "核查",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	created, _, err := svc.Risks.GenerateFromInterview(admin.ID, pid, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if created < 1 {
		t.Errorf("GenerateFromInterview created = %d, want >= 1", created)
	}
	if _, err := svc.Risks.GenerateFromAllSources(admin.ID, pid, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// ⑨ 风险分析：单条 + 批量（默认阈值 15/6）
	if _, err := svc.Risks.Analyze(admin.ID, rid1, 4, 3, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Risks.AnalyzeBatch(admin.ID, []int64{rid2}, 5, 3, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	a1, _ := svc.Risks.repo.GetAnalysis(rid1)
	if a1.RiskLevel != "medium" { // 4×3=12，默认阈值 medium
		t.Errorf("rid1 level = %q, want medium", a1.RiskLevel)
	}
	a2, _ := svc.Risks.repo.GetAnalysis(rid2)
	if a2.RiskLevel != "high" { // 5×3=15 ≥ 15 → high
		t.Errorf("rid2 level = %q, want high", a2.RiskLevel)
	}

	// ⑩ 风险处置 + 复算 + 复评计划
	if err := svc.Risks.SaveDisposal(admin.ID, &models.RiskDisposal{
		RiskID: rid1, DisposalMeasures: "补充制度并发布", Priority: "高",
		Deadline: "2026-06-30", CompletionStatus: "pending",
	}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Reassess.RecomputeAndSnapshot(admin.ID, pid, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	planID, err := svc.Reassess.CreateReassessmentPlan(admin.ID, pid, "2026-07-15", "全流程复评", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	plans, _ := svc.Reassess.DuePlans("2026-12-31")
	if len(plans) == 0 {
		t.Error("reassessment plan should be due")
	}
	_ = planID

	// ⑪ 报告三格式
	outDir := filepath.Join(dir, "reports")
	docxPath, err := svc.Reports.GenerateDocx(admin.ID, pid, outDir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if st, e := os.Stat(docxPath); e != nil || st.Size() < 1024 {
		t.Fatalf("docx missing/too small: %v", e)
	}
	xlsxPath, err := svc.Reports.GenerateExcel(admin.ID, pid, outDir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if st, e := os.Stat(xlsxPath); e != nil || st.Size() < 1024 {
		t.Fatalf("xlsx missing/too small: %v", e)
	}
	pdfPath, err := svc.Reports.GeneratePDF(admin.ID, pid, outDir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if st, e := os.Stat(pdfPath); e != nil || st.Size() < 1024 {
		t.Fatalf("pdf missing/too small: %v", e)
	}
	history, _ := svc.Reports.history.ListReportHistory(pid)
	if len(history) != 3 {
		t.Errorf("report history = %d, want 3 (docx/xlsx/pdf)", len(history))
	}

	// ⑫ 审计与统计终验
	_, total, err := svc.Audits.Query(repositories.QueryLogQuery{Page: 1, PageSize: 500})
	if err != nil {
		t.Fatal(err)
	}
	if total < 10 {
		t.Errorf("audit logs = %d, want >= 10（登录/建项/访谈/识别/分析/处置/报告全程留痕）", total)
	}
	vc, err := svc.Audits.VerifyChain()
	if err != nil || !vc.OK {
		t.Fatalf("audit chain invalid: %+v err=%v", vc, err)
	}
	csvPath := filepath.Join(dir, "audit.csv")
	if err := svc.System.ExportAuditCSV(admin.ID, repositories.QueryLogQuery{Page: 1, PageSize: 500}, csvPath, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if raw, e := os.ReadFile(csvPath); e != nil || len(raw) < 500 {
		t.Errorf("audit csv too small: %v", e)
	}

	st, err := svc.Stats.Dashboard()
	if err != nil {
		t.Fatal(err)
	}
	if st.AnalysesTotal < 2 {
		t.Errorf("stats analyses = %d, want >= 2", st.AnalysesTotal)
	}
	if st.InterviewDone != 169 {
		t.Errorf("stats interview done = %d, want 169", st.InterviewDone)
	}
	if st.ReportsGenerated < 3 {
		t.Errorf("stats reports = %d, want >= 3", st.ReportsGenerated)
	}
	// 风险等级分布与库内评定一致（默认阈值：12→medium、15→high）
	totalLevels := 0
	for _, lv := range []string{"重大", "高", "中", "低", "轻微"} {
		totalLevels += st.RiskLevels[lv]
	}
	if totalLevels < 2 {
		t.Errorf("risk levels distribution total = %d, want >= 2", totalLevels)
	}

	// ⑬ 备份与恢复文件校验（VACUUM INTO 生成一致性快照；BackupDatabase 全链路由 TestSystemService 覆盖）
	backupPath := filepath.Join(dir, "e2e_backup.db")
	if _, err := svc.DB.Exec("VACUUM INTO '" + backupPath + "'"); err != nil {
		t.Fatal(err)
	}
	vr, err := svc.System.ValidateBackup(backupPath)
	if err != nil || vr.Users < 1 {
		t.Fatalf("backup validate: %+v err=%v", vr, err)
	}
}

func findResultItem(t *testing.T, svc *Services, pid int64, result string) *models.InterviewResult {
	t.Helper()
	list, err := svc.Interviews.GetResults(pid)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.Result == result {
			return r
		}
	}
	return nil
}

