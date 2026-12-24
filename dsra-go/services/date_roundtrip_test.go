package services

// date_roundtrip_test.go —— 回归：DATE/TIMESTAMP 声明列回读 string 字段必须
// 与写入值一致。修复前驱动对日期声明列无条件 parseTime（无时区串按 UTC 解析），
// 扫描进 string 得 "2026-01-15T00:00:00Z" 形态并随二次保存固化、随报告扩散。
// 修复：SELECT 对日期列 CAST(col AS TEXT) 剥离 decltype；report_history
// generated_at（UTC）由后端转换为本地时间串。

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"dsra-go/models"
	"dsra-go/repositories"
)

func TestDateFieldsRoundtrip(t *testing.T) {
	svc := newBundleTestServices(t)
	if err := svc.Bootstrap(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "日期回读项目")

	// 1) 项目基本信息的评估起止日期
	if err := svc.Projects.UpdateBasicInfo(admin.ID, &models.Project{
		ID: pid, AssessmentStartDate: "2026-01-15", AssessmentEndDate: "2026-02-20",
	}, "127.0.0.1"); err != nil {
		t.Fatalf("update basic info: %v", err)
	}
	p, err := svc.Projects.Get(pid)
	if err != nil {
		t.Fatal(err)
	}
	if p.AssessmentStartDate != "2026-01-15" {
		t.Errorf("start_date = %q, want 2026-01-15（T/Z 形态即驱动 parseTime 污染）", p.AssessmentStartDate)
	}
	if p.AssessmentEndDate != "2026-02-20" {
		t.Errorf("end_date = %q, want 2026-02-20", p.AssessmentEndDate)
	}

	// 2) 处置建议期限
	rid, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全管理", RiskCategory: "策略",
		RiskDescription: "日期回读风险", RiskSource: "访谈",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Risks.SaveDisposal(admin.ID, &models.RiskDisposal{
		RiskID: rid, DisposalMeasures: "整改", Priority: "高", Deadline: "2026-06-30",
	}, "127.0.0.1"); err != nil {
		t.Fatalf("save disposal: %v", err)
	}
	d, err := svc.Risks.GetDisposal(rid)
	if err != nil {
		t.Fatal(err)
	}
	if d.Deadline != "2026-06-30" {
		t.Errorf("deadline = %q, want 2026-06-30", d.Deadline)
	}

	// 3) 报告历史时间：应为本地墙钟 19 位串（无 T/Z），且与当前本地时间接近
	hist := repositories.NewHistoryRepo(svc.DB)
	if _, err := hist.SaveReportHistory(pid, "V1.0", "report.docx", admin.ID); err != nil {
		t.Fatal(err)
	}
	records, err := hist.ListReportHistory(pid)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) == 0 {
		t.Fatal("no report history")
	}
	gen := records[0].GeneratedAt
	okFmt, _ := regexp.MatchString(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$`, gen)
	if !okFmt {
		t.Errorf("generated_at = %q, want local 19-char form without T/Z", gen)
	}
	genTime, perr := time.ParseInLocation("2006-01-02 15:04:05", gen, time.Local)
	if perr != nil {
		t.Fatalf("parse generated_at %q: %v", gen, perr)
	}
	if diff := time.Since(genTime); diff < -time.Minute || diff > 2*time.Minute {
		t.Errorf("generated_at %s not near local now (diff %v) —— UTC 串被当本地显示会早 8 小时", gen, diff)
	}
	_ = strings.TrimSpace
}
