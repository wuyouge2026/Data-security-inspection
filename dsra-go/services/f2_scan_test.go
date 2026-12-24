package services

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dsra-go/core"
	"dsra-go/execution"
	"dsra-go/repositories"
)

// TestF2ScanLifecycle F2 全链路回归：门禁→白名单→扫描→持久化→审计。
func TestF2ScanLifecycle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DSRA_RULES_DIR", "../../rules")
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令（审计修复 #4 后默认随机）
	db, err := core.MustOpen(filepath.Join(dir, "f2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	svc := New(db)
	svc.System.SetDBPath(filepath.Join(dir, "f2.db"))
	svc.EvidenceImports.SetDBPath(filepath.Join(dir, "f2.db"))
	svc.LayerB.SetDBPath(filepath.Join(dir, "f2.db"))
	orch := execution.NewOrchestrator(1)
	defer orch.Close()
	svc.LayerB.SetOrchestrator(orch)
	if err := svc.Bootstrap(dir); err != nil {
		t.Fatal(err)
	}
	admin, err := svc.Auth.Login("admin", "admin123", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	pid, err := svc.Projects.Create(admin.ID, "F2测试项目", "测试单位", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// ---- 门禁负向：授权凭证缺失 → 拒绝且审计留痕 ----
	if _, err := svc.LayerB.StartScan(admin.ID, pid, "127.0.0.1", "", nil, "127.0.0.1", ""); err == nil {
		t.Fatal("empty scope_ref should be rejected")
	}
	logs, total, _ := svc.Audits.Query(repositories.QueryLogQuery{Keyword: "授权凭证缺失", Page: 1, PageSize: 10})
	if total < 1 || len(logs) < 1 {
		t.Error("gate rejection should be audited")
	}

	// ---- 白名单抑制：端口规则屏蔽监听端口 ----
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aerr := l.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	portRule, err := svc.LayerB.AddRule(admin.ID, "port", itoa(port), "F2测试例外", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// ---- 扫描（带授权）→ 端口被抑制 → 无开放服务 → 无 ASSET-HOST partial ----
	taskID, err := svc.LayerB.StartScan(admin.ID, pid, "127.0.0.1", "F2授权测试", []int{port}, "127.0.0.1", "")
	if err != nil {
		t.Fatalf("start scan: %v", err)
	}
	waitScanDone(t, svc, pid, taskID, 10*time.Second)
	imports, _ := svc.EvidenceImports.ListImports(pid)
	if len(imports) != 1 {
		t.Fatalf("imports = %d, want 1", len(imports))
	}
	findings, _ := svc.EvidenceImports.ListFindings(pid, imports[0].ID, "")
	for _, f := range findings {
		if f.RuleID == "ASSET-HOST" && f.Verdict == "partial" {
			t.Errorf("whitelisted port should be suppressed: %+v", f)
		}
	}
	// 命中计数回写
	rules, _ := svc.LayerB.ListRules(pid)
	for _, w := range rules {
		if w.ID == portRule && w.HitCount == 0 {
			t.Errorf("whitelist hit_count not incremented: %+v", w)
		}
	}

	// ---- IP 白名单抑制整个主机 ----
	_, err = svc.LayerB.AddRule(admin.ID, "ip", "127.0.0.1", "F2主机例外", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	task2, err := svc.LayerB.StartScan(admin.ID, pid, "127.0.0.1", "F2授权测试2", []int{port}, "127.0.0.1", "")
	if err != nil {
		t.Fatal(err)
	}
	waitScanDone(t, svc, pid, task2, 10*time.Second)
	imports2, _ := svc.EvidenceImports.ListImports(pid)
	if len(imports2) != 2 {
		t.Fatalf("imports after 2 scans = %d, want 2", len(imports2))
	}
	findings2, _ := svc.EvidenceImports.ListFindings(pid, imports2[0].ID, "")
	if len(findings2) != 0 {
		t.Errorf("fully suppressed scan should produce 0 findings, got %d", len(findings2))
	}

	// ---- 审计：授权+扫描完成+白名单操作留痕（按模块过滤）----
	_, total2, _ := svc.Audits.Query(repositories.QueryLogQuery{Page: 1, PageSize: 100})
	if total2 < 4 {
		t.Errorf("audit entries = %d, want >= 4（含门禁/扫描/白名单）", total2)
	}

	// ---- 清理 ----
	_ = os.Remove(backupPath2(dir))
	_ = strings.TrimSpace("")
}

func backupPath2(dir string) string { return filepath.Join(dir, "nonexistent") }
