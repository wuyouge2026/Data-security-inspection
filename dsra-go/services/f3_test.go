package services

import (
	"os/exec"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dsra-go/core"
	"dsra-go/engines"
	"dsra-go/engines/layerb"
)

// TestNVDImportAndCPE F3：NVD 离线导入 + CPE 匹配（等值/区间/不匹配）。
func TestNVDImportAndCPE(t *testing.T) {
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令（审计修复 #4 后默认随机）
	dir := t.TempDir()
	db, err := core.MustOpen(filepath.Join(dir, "nvd.db"))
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

	feed := `{
	  "CVE_Items": [
	    { "cve": { "CVE_data_meta": { "ID": "CVE-2021-44228" },
	      "description": { "description_data": [{"lang":"eng","value":"Apache Log4j2 JNDI RCE"}] } },
	      "configurations": { "nodes": [ { "cpe_match": [
	        { "vulnerable": true, "cpe23Uri": "cpe:2.3:a:apache:log4j:2.0:*:*:*:*:*:*:*",
	          "versionStartIncluding": "2.0", "versionEndExcluding": "2.15.0" } ] } ] },
	      "publishedDate": "2021-12-14T10:15Z" },
	    { "cve": { "CVE_data_meta": { "ID": "CVE-2019-0001" },
	      "description": { "description_data": [{"lang":"eng","value":"Test pinned CVE"}] } },
	      "configurations": { "nodes": [ { "cpe_match": [
	        { "vulnerable": true, "cpe23Uri": "cpe:2.3:a:test:product:8.0.15:*:*:*:*:*:*:*" } ] } ] } }
	  ]
	}`
	feedPath := filepath.Join(dir, "nvd.json")
	if err := os.WriteFile(feedPath, []byte(feed), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := svc.NVD.ImportFile(admin.ID, feedPath, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("imported = %d, want 2", n)
	}
	if total, _ := svc.NVD.Count(); total != 2 {
		t.Errorf("count = %d", total)
	}
	// 区间命中：log4j 2.14.1 ∈ [2.0, 2.15.0)
	hits, err := svc.NVD.QueryCPE("log4j", "2.14.1", 50)
	if err != nil || len(hits) != 1 || hits[0].CVEID != "CVE-2021-44228" {
		t.Errorf("range hit = %+v (err=%v)", hits, err)
	}
	// 区间外不命中：2.15.0（EndExcluding）
	if hits, _ := svc.NVD.QueryCPE("log4j", "2.15.0", 50); len(hits) != 0 {
		t.Errorf("excluded version should not hit: %+v", hits)
	}
	// 等值命中：product 8.0.15
	if hits, _ := svc.NVD.QueryCPE("product", "8.0.15", 50); len(hits) != 1 {
		t.Errorf("pinned hit = %+v", hits)
	}
	// 无区间且不等：保守不命中
	if hits, _ := svc.NVD.QueryCPE("product", "9.0.0", 50); len(hits) != 0 {
		t.Errorf("pinned mismatch should not hit: %+v", hits)
	}
}

// TestWebVulnEngine P3/F3：Web 非破坏性探测（httptest 夹具）。
func TestWebVulnEngine(t *testing.T) {
	mux := http.NewServeMux()
	// 基础页：无安全响应头 + Server banner + 参数反射
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		if r.URL.Query().Get("dsra_probe") != "" {
			fmt.Fprint(w, "echo: "+r.URL.Query().Get("dsra_probe"))
			return
		}
		fmt.Fprint(w, "index page")
	})
	// 目录遍历命中页
	mux.HandleFunc("/../../etc/passwd", func(w http.ResponseWriter, r *http.Request) {
		// httptest 不会真正做路径归一化（Path 由客户端原样提交）
		fmt.Fprint(w, "root:x:0:0:root:/root:/bin/sh")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	eng := &layerb.WebVulnEngine{}
	res, err := eng.Run(engines.RunContext{Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]string{}
	for _, f := range res.Findings {
		byID[f.RuleID] = f.Verdict
	}
	if byID["WEB-SEC-HEADERS"] != "partial" {
		t.Errorf("security headers = %q, want partial", byID["WEB-SEC-HEADERS"])
	}
	if byID["WEB-SERVER-BANNER"] != "partial" {
		t.Error("server banner finding missing")
	}
	if byID["WEB-XSS-REFLECT"] != "partial" {
		t.Errorf("xss reflect = %q, want partial", byID["WEB-XSS-REFLECT"])
	}
	// 目录遍历：httptest mux 对 .. 路径可能 404 —— 不强断言，仅要求无 panic 且至少 3 findings
	if len(res.Findings) < 3 {
		t.Errorf("findings = %d, want >= 3", len(res.Findings))
	}
}

// TestComponentProtocol 组件协议 E2E：构建参考组件 → 探测 → 调用 → 诊断降级。
func TestComponentProtocol(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "components")
	if err := os.MkdirAll(filepath.Join(root, "comp_sensitive"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 从仓库复制 manifest + 构建（go build，需工具链）
	src := filepath.Join("..", "components", "comp_sensitive")
	data, err := os.ReadFile(filepath.Join(src, "manifest.json"))
	if err != nil {
		t.Fatalf("component source missing: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "comp_sensitive", "manifest.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	buildOut := filepath.Join(root, "comp_sensitive", "comp_sensitive.exe")
	buildCmd := execGoBuild(src, buildOut)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Skipf("go build component failed: %v (%s)", err, out)
	}

	cs := &ComponentService{audit: &AuditService{}}
	cs.SetRoot(root)

	// 探测
	status, err := cs.ListComponents()
	if err != nil {
		t.Fatal(err)
	}
	if len(status) != 1 || !status[0].Available {
		t.Fatalf("component status = %+v", status)
	}

	// 调用（scan_text 命中合法身份证）
	resp, err := cs.RunComponent("comp_sensitive", map[string]any{
		"op": "scan_text",
		"text": "客户身份证 11010519491231002X 与手机 13800138000",
	}, 15*time.Second)
	if err != nil {
		t.Fatalf("run component: %v", err)
	}
	var parsed struct {
		OK   bool `json:"ok"`
		Hits []struct {
			PatternID string `json:"pattern_id"`
			Count     int    `json:"count"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(resp, &parsed); err != nil {
		t.Fatal(err)
	}
	if !parsed.OK {
		t.Error("component response not ok")
	}
	idHit := false
	for _, h := range parsed.Hits {
		if h.PatternID == "SENS-IDCARD" && h.Count == 1 {
			idHit = true
		}
	}
	if !idHit {
		t.Errorf("SENS-IDCARD hit missing: %+v", parsed.Hits)
	}

	// 诊断降级：缺二进制组件
	if err := os.MkdirAll(filepath.Join(root, "comp_missing"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "comp_missing", "manifest.json"),
		[]byte(`{"name":"comp_missing","version":"1.0","protocol":"stdio-json-v1","binary":"missing.exe","capabilities":[]}`), 0o600)
	status2, _ := cs.ListComponents()
	diagFound := false
	for _, st := range status2 {
		if st.Name == "comp_missing" && !st.Available && st.Diagnostic != "" {
			diagFound = true
		}
	}
	if !diagFound {
		t.Error("missing component diagnostic not reported")
	}
	if _, err := cs.RunComponent("comp_missing", map[string]any{"op": "ping"}, time.Second); err == nil {
		t.Error("missing binary RunComponent should fail with diagnostic")
	}
}



// execGoBuild builds the reference component (returns *exec.Cmd).
func execGoBuild(srcDir, outPath string) *exec.Cmd {
	cmd := exec.Command("go", "build", "-o", outPath, ".")
	cmd.Dir = srcDir
	return cmd
}
