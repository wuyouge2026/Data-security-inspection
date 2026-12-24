package services

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dsra-go/core"
	"dsra-go/execution"
	"dsra-go/repositories"
)

// TestLayerBScanGateAndWhitelist F2 回归：授权门禁负向 + 白名单抑制 + 扫描持久化。
func TestLayerBScanGateAndWhitelist(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DSRA_RULES_DIR", "../../rules")
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令（审计修复 #4 后默认随机）
	dbPath := filepath.Join(dir, "f2.db")
	db, err := core.MustOpen(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }() // 释放句柄，避免 TempDir 清理失败
	svc := New(db)
	svc.System.SetDBPath(dbPath)
	svc.EvidenceImports.SetDBPath(dbPath)
	svc.LayerB.SetDBPath(dbPath)
	orch := execution.NewOrchestrator(1)
	defer orch.Close()
	svc.LayerB.SetOrchestrator(orch)
	// 事件收集（前端经 Wails Events 接收同类数据）
	var events []string
	svc.LayerB.SetEmitter(func(event string, payload any) {
		events = append(events, event)
	})
	if err := svc.Bootstrap(dir); err != nil {
		t.Fatal(err)
	}
	admin, err := svc.Auth.Login("admin", "admin123", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	pid, err := svc.Projects.Create(admin.ID, "F2扫描项目", "测试单位", "127.0.0.1")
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

	// ---- 白名单抑制：port 规则屏蔽监听端口 ----
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	// 监听不关闭（保持端口开放）
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// 添加两条白名单：端口规则（生效）+ IP 规则（生效后抑制整个主机）
	portRule, err := svc.LayerB.AddRule(admin.ID, "port", itoa(port), "自检例外", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// ---- 扫描（带授权）→ 结果持久化为证据草批 ----
	taskID, err := svc.LayerB.StartScan(admin.ID, pid, "127.0.0.1", "委托书自检-001", []int{port}, "127.0.0.1", "")
	if err != nil {
		t.Fatalf("start scan: %v", err)
	}
	waitScanDone(t, svc, pid, taskID, 10*time.Second)

	imports, _ := svc.EvidenceImports.ListImports(pid)
	if len(imports) != 1 {
		t.Fatalf("evidence imports = %d, want 1（层次B结果持久化）", len(imports))
	}
	findings, _ := svc.EvidenceImports.ListFindings(pid, imports[0].ID, "")
	// 端口被白名单抑制 → 无开放服务 → 仅不应出现 ASSET-HOST partial
	for _, f := range findings {
		if f.RuleID == "ASSET-HOST" && f.Verdict == "partial" {
			t.Errorf("whitelisted port should be suppressed: %+v", f)
		}
	}
	// 命中计数回写
	rules, _ := svc.LayerB.ListRules(pid)
	for _, w := range rules {
		if w.ID == portRule && w.HitCount == 0 {
			// 抑制发生在 SuppressPort → 命中 +1
			t.Errorf("whitelist hit_count not incremented: %+v", w)
		}
	}

	// ---- IP 白名单抑制整个主机 ----
	ipRule, err := svc.LayerB.AddRule(admin.ID, "ip", "127.0.0.1", "本机例外", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	_ = ipRule
	task2, err := svc.LayerB.StartScan(admin.ID, pid, "127.0.0.1", "委托书自检-002", []int{port}, "127.0.0.1", "")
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

	// ---- 事件桥验证：进度/完成事件已发出 ----
	foundProgress := false
	for _, e := range events {
		if e == "layerb:done" || e == "layerb:progress" {
			foundProgress = true
		}
	}
	if !foundProgress {
		t.Error("no layerb events emitted")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// waitScanDone 轮询等待任务完成（完成标志：含任务 ID 的证据批次已登记）。
func waitScanDone(t *testing.T, svc *Services, projectID int64, taskID string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		imports, err := svc.EvidenceImports.ListImports(projectID)
		if err == nil {
			for _, im := range imports {
				if strings.Contains(im.SourceName, taskID) {
					return
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("scan %s did not complete within %v", taskID, timeout)
}

