package services

import (
	"path/filepath"
	"strings"
	"testing"

	"dsra-go/core"
	"dsra-go/models"
	"dsra-go/reportgen"
)

// TestReportGenerationEndToEnd P4：装配 → docx → pdf → 历史登记。
// 生成物供 scripts/verify_report_docx.py（python-docx）做跨语言结构互验。
func TestReportGenerationEndToEnd(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DSRA_RULES_DIR", "../../rules")
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令（审计修复 #4 后默认随机）
	db, err := core.MustOpen(filepath.Join(dir, "report_e2e.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	svc := New(db)
	if err := svc.Bootstrap(dir); err != nil {
		t.Fatal(err)
	}
	admin, err := svc.Auth.Login("admin", "admin123", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	pid, err := svc.Projects.Create(admin.ID, "报告生成端到端项目", "测试单位", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Projects.AddTeamMember(admin.ID, &models.AssessmentTeamMember{
		ProjectID: pid, Name: "评估员甲", Department: "安全部", Position: "高级工程师",
		Role: "组长", TaskAllocation: "访谈与技术核查",
	}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	// 调研数据（业务系统/分类分级/处理活动/安全事件）经 SQL 直插（测试专用，
	// 生产路径由前端表单经服务层写入）
	for _, stmt := range []struct{ q string; args []any }{
		{"INSERT INTO business_systems (project_id, name, description, data_types, user_scale) VALUES (?,?,?,?,?)",
			[]any{pid, "业务系统A", "核心数据平台", "个人信息、业务数据", "1 万以内"}},
		{"INSERT INTO data_classification (project_id, data_name, data_category, data_level, data_volume, storage_location) VALUES (?,?,?,?,?,?)",
			[]any{pid, "客户信息表", "个人信息", "高", "10 万条", "MySQL 主库"}},
		{"INSERT INTO data_activities (project_id, activity_type, activity_description, data_subject, processing_purpose) VALUES (?,?,?,?,?)",
			[]any{pid, "收集", "用户注册信息采集", "平台用户", "账号注册与实名认证"}},
		{"INSERT INTO security_incidents (project_id, incident_name, incident_date, incident_content, incident_result) VALUES (?,?,?,?,?)",
			[]any{pid, "弱口令登录尝试", "2026-10-01", "审计发现 3 次口令错误", "已封禁来源 IP"}},
	} {
		if _, err := db.Exec(stmt.q, stmt.args...); err != nil {
			t.Fatalf("seed %q: %v", stmt.q[:40], err)
		}
	}

	// 风险 + 分析 + 处置
	r1, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全管理", RiskCategory: "制度缺失",
		RiskDescription: "数据分类分级制度未建立并有效执行", RiskSource: "调研访谈",
	}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全技术", RiskCategory: "口令策略",
		RiskDescription: "数据库存在弱口令账号", RiskSource: "技术核查",
	}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	out1, err := svc.Risks.Analyze(admin.ID, r1, 5, 3, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if out1.StandardLevel != "重大" {
		t.Errorf("analysis1 standard = %q, want 重大", out1.StandardLevel)
	}
	if _, err = svc.Risks.Analyze(admin.ID, r2, 3, 2, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err = svc.Risks.SaveDisposal(admin.ID, &models.RiskDisposal{
		RiskID: r2, DisposalMeasures: "立即禁用弱口令账号并启用口令复杂度校验",
		Priority: "高", ResponsiblePerson: "DBA", Deadline: "2026-12-01",
	}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	// 访谈结果（供第 2 章统计）
	items, _ := svc.Interviews.LoadItems("")
	_ = svc.Interviews.SaveResults(admin.ID, pid, []models.InterviewResult{
		{ItemID: items[0].ID, TargetType: "企业", Result: "符合"},
		{ItemID: items[1].ID, TargetType: "企业", Result: "部分符合"},
		{ItemID: items[2].ID, TargetType: "企业", Result: "不符合"},
	}, "127.0.0.1")

	if reportgen.FindCJKFont() == "" {
		t.Skip("未找到中文字体（SimHei），PDF 生成跳过；docx 不受影响")
	}
	outDir := filepath.Join("..", "testdata", "output", "report_e2e")
	docxPath, err := svc.Reports.GenerateDocx(admin.ID, pid, outDir, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate docx: %v", err)
	}
	if !strings.HasSuffix(docxPath, ".docx") {
		t.Errorf("docx path = %s", docxPath)
	}
	pdfPath, err := svc.Reports.GeneratePDF(admin.ID, pid, outDir, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate pdf: %v", err)
	}
	if !strings.HasSuffix(pdfPath, ".pdf") {
		t.Errorf("pdf path = %s", pdfPath)
	}

	hist, err := svc.Reports.ListHistory(pid)
	if err != nil || len(hist) != 2 {
		t.Fatalf("history = %d (err=%v), want 2", len(hist), err)
	}

	// 生成物留存在固定目录供 python-docx 互验（复制到 testdata/output）
	t.Logf("docx=%s", docxPath)
	t.Logf("pdf=%s", pdfPath)
}
