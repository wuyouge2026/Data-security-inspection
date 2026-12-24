package services

// parity_round6_test.go —— 第六轮补齐回归：登录失败锁定（O11）/ Excel 报告导出 / 批量分析。

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"dsra-go/models"
)

// TestLoginLockout O11：连续 5 次失败锁 5 分钟；成功清零。
func TestLoginLockout(t *testing.T) {
	svc := newBundleTestServices(t)
	if err := svc.Bootstrap(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	admin := loginAdmin(t, svc)
	_ = admin

	// 4 次失败：未锁定
	for i := 0; i < 4; i++ {
		if _, err := svc.Auth.Login("admin", "wrong-password", "127.0.0.1"); err == nil {
			t.Fatalf("attempt %d should fail", i+1)
		}
	}
	// 第 5 次失败：置锁（本次仍返回普通认证错误，与 Python O11 行为一致）
	if _, err := svc.Auth.Login("admin", "wrong-password", "127.0.0.1"); err == nil {
		t.Fatal("5th failure should fail")
	}
	// 锁定中：正确口令也被拒（锁定提示）
	if _, err := svc.Auth.Login("admin", "admin123", "127.0.0.1"); err == nil || !strings.Contains(err.Error(), "锁定") {
		t.Fatalf("locked account should reject correct password, got: %v", err)
	}
	// 手动解锁（模拟 5 分钟超时）：清 locked_until 后登录成功并清零
	if _, err := svc.DB.Exec("UPDATE users SET locked_until = NULL WHERE username = 'admin'"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Auth.Login("admin", "admin123", "127.0.0.1"); err != nil {
		t.Fatalf("after unlock, login should succeed: %v", err)
	}
	// 清零验证：再失败一次不应立即锁定提示（failed_attempts 从 0 重新累计）
	if _, err := svc.Auth.Login("admin", "wrong", "127.0.0.1"); err == nil || strings.Contains(err.Error(), "锁定") {
		t.Errorf("counter should reset after success; got: %v", err)
	}
}

// TestLoginLockDuration 回归：锁定时长必须 ≈5 分钟。
// 曾有缺陷：IsLoginLocked 用 time.Parse（无时区按 UTC）解析本地时间字符串，
// 在 UTC+8 环境把 5 分钟锁放大为 8 小时+（界面显示“约 407 分钟后重试”）。
func TestLoginLockDuration(t *testing.T) {
	svc := newBundleTestServices(t)
	if err := svc.Bootstrap(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	admin := loginAdmin(t, svc)
	_ = admin

	for i := 0; i < 5; i++ {
		if _, err := svc.Auth.Login("admin", "wrong-password", "127.0.0.1"); err == nil {
			t.Fatalf("attempt %d should fail", i+1)
		}
	}
	// 触发锁定后，用正确口令探测锁定提示中的剩余分钟数
	_, err := svc.Auth.Login("admin", "admin123", "127.0.0.1")
	if err == nil || !strings.Contains(err.Error(), "锁定") {
		t.Fatalf("account should be locked, got: %v", err)
	}
	m := regexp.MustCompile("请约 (\\d+) 分钟后重试").FindStringSubmatch(err.Error())
	if m == nil {
		t.Fatalf("lock message missing remain minutes: %v", err)
	}
	n, convErr := strconv.Atoi(m[1])
	if convErr != nil {
		t.Fatalf("bad remain minutes %q: %v", m[1], convErr)
	}
	// 真实锁定 5 分钟：剩余显示只可能为 5 或 6（int(分钟)+1）；
	// 时区错位缺陷下会是 ≈485（UTC+8）。
	if n > 6 || n < 4 {
		t.Fatalf("lock duration inflated/shrunk: got %d minutes, want ~5 (msg: %s)", n, err.Error())
	}
}

// TestGenerateExcelReport Excel 多工作表导出（含数据行与无数据跳过）。
func TestGenerateExcelReport(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "Excel报告项目")

	// 造一条风险+分析，使风险/分析工作表非空
	rid, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全管理", RiskCategory: "策略",
		RiskDescription: "缺口令策略", RiskSource: "访谈",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Risks.Analyze(admin.ID, rid, 3, 2, ""); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()
	path, err := svc.Reports.GenerateExcel(admin.ID, pid, outDir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, ".xlsx") {
		t.Errorf("path = %q", path)
	}
	// 历史登记
	history, _ := svc.Reports.ListHistory(pid)
	if len(history) != 1 {
		t.Errorf("history = %d, want 1", len(history))
	}
}

// TestBatchAnalyze 批量分析：重算已有记录 + 未分析跳过计数。
func TestBatchAnalyze(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "批量分析项目")

	rid1, _ := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全技术", RiskCategory: "日志",
		RiskDescription: "日志未开启", RiskSource: "核查",
	}, "")
	rid2, _ := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全管理", RiskCategory: "制度",
		RiskDescription: "制度缺失", RiskSource: "访谈",
	}, "")
	// rid1 分析（可能性超限值 9 → 钳制验证）。
	// 修复后 Analyze 拒绝越界输入（与 AnalyzeBatch 同口径），改由仓储直写
	// 越界值模拟历史数据，验证目标不变：BatchAnalyze 重算时对库内越界值钳制。
	if _, err := svc.Risks.Analyze(admin.ID, rid1, 4, 3, ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Risks.repo.UpsertAnalysis(rid1, 4, 9, 20, "high", admin.ID); err != nil {
		t.Fatal(err)
	}
	// rid2 只识别不分析
	rep, err := svc.Risks.BatchAnalyze(admin.ID, pid, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if rep["updated"] != 1 || rep["unanalyzed"] != 1 {
		t.Fatalf("batch = %+v", rep)
	}
	out, _ := svc.Risks.GetAnalysis(rid1)
	if out.HazardLevel != 4 || out.Likelihood != 3 {
		t.Errorf("clamped = %d×%d, want 4×3", out.HazardLevel, out.Likelihood)
	}
	if _, err := svc.Risks.GetAnalysis(rid2); err == nil {
		t.Error("unanalyzed risk should not have analysis record")
	}
}
