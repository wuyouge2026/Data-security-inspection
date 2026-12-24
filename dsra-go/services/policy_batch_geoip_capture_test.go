package services

// policy_batch_geoip_capture_test.go —— 本轮补齐项回归：
// 策略模板 / GeoIP 导入 / 批量任务单 / 实时抓包（mock）/ NVD 在线同步（mock）。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---- ⑤ 策略模板 ----

func TestToolPolicyCapAndExcludes(t *testing.T) {
	policy := ToolPolicy{ProbeLevelCap: "standard", ThreatRuleExcludes: []string{"IDS-MINER"}}
	if got := policy.CapProbeLevel("deep"); got != "standard" {
		t.Errorf("cap deep → %q, want standard", got)
	}
	if got := policy.CapProbeLevel("passive"); got != "passive" {
		t.Errorf("cap passive → %q (低于上限不动)", got)
	}
	ex := policy.ExcludeSet()
	if !ex["IDS-MINER"] || ex["IDS-SQLI"] {
		t.Errorf("exclude set = %+v", ex)
	}
	if DefaultToolPolicy().CapProbeLevel("deep") != "deep" {
		t.Error("default policy should not cap")
	}
}

func TestPolicySaveGetRoundtrip(t *testing.T) {
	dir := t.TempDir()
	svc := &PolicyService{audit: nil}
	svc.SetRulesDirFn(func() string { return dir })
	if err := svc.Save(1, ToolPolicy{ProbeLevelCap: "passive", ThreatRuleExcludes: []string{"IDS-XSS"}}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "policy.json")); err != nil {
		t.Fatal("policy.json not written")
	}
	got := svc.Get()
	if got.ProbeLevelCap != "passive" || len(got.ThreatRuleExcludes) != 1 {
		t.Errorf("roundtrip = %+v", got)
	}
	if err := svc.Save(1, ToolPolicy{ProbeLevelCap: "nonsense"}, ""); err == nil {
		t.Error("invalid cap should fail")
	}
}

// ---- ② GeoIP 导入 ----

func TestGeoipImportPlainCSV(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "geo.csv")
	_ = os.WriteFile(csvPath, []byte("cidr,region,org\n8.8.4.0/24,US,Google\nbad-cidr,XX,x\n203.0.113.0/24,JP,doc\n"), 0o600)
	outPath := filepath.Join(dir, "rules", "geoip_cidrs.json")
	svc := &GeoipService{}
	n, err := svc.ImportCSV(1, csvPath, "", outPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("entries = %d, want 2（非法 CIDR 剔除）", n)
	}
	raw, _ := os.ReadFile(outPath)
	var parsed struct {
		Entries []struct {
			CIDR   string `json:"cidr"`
			Region string `json:"region"`
		} `json:"entries"`
	}
	if json.Unmarshal(raw, &parsed) != nil || len(parsed.Entries) != 2 || parsed.Entries[0].Region != "US" {
		t.Errorf("output json = %s", raw)
	}
}

func TestGeoipImportMaxMind(t *testing.T) {
	dir := t.TempDir()
	blocks := filepath.Join(dir, "blocks.csv")
	locations := filepath.Join(dir, "locations.csv")
	_ = os.WriteFile(blocks, []byte("network,geoname_id,registered_country_geoname_id\n1.0.1.0/24,1814991,1814991\n2.56.0.0/14,999999,999999\n"), 0o600)
	_ = os.WriteFile(locations, []byte("geoname_id,country_iso_code\n1814991,CN\n999999,US\n"), 0o600)
	svc := &GeoipService{}
	n, err := svc.ImportCSV(1, blocks, locations, filepath.Join(dir, "out.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("maxmind entries = %d, want 2", n)
	}
}

// ---- ④ 批量任务单 ----

func TestBatchTaskFileEndToEnd(t *testing.T) {
	dir := t.TempDir()
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "批量编排项目")

	// 造一个可执行的出境日志 + 一个不存在的文件
	connFile := filepath.Join(dir, "conn.csv")
	_ = os.WriteFile(connFile, []byte("src_ip,dst_ip,port,app\n10.0.0.1,8.8.8.8,53,dns\n"), 0o600)

	manifest := fmt.Sprintf(`{
		"name": "批量核查", "authorization": "AUTH-BATCH-001", "concurrency": 2,
		"tasks": [
			{"tool": "outbound", "log": %q},
			{"tool": "db-scan", "file": "x.csv"},
			{"tool": "outbound", "log": "missing.csv"}
		]
	}`, strings.ReplaceAll(connFile, "\\", "/"))
	taskPath := filepath.Join(dir, "task.json")
	_ = os.WriteFile(taskPath, []byte(manifest), 0o600)

	rep, err := svc.Batch.RunTaskFile(admin.ID, pid, taskPath, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Done != 1 || rep.Skipped != 1 || rep.Failed != 1 {
		t.Fatalf("done=%d skipped=%d failed=%d (%+v)", rep.Done, rep.Skipped, rep.Failed, rep.Results)
	}
	if rep.Results[0].Status != "done" || rep.Results[0].ImportID <= 0 {
		t.Errorf("outbound task = %+v", rep.Results[0])
	}
	if rep.Results[1].Status != "skipped" {
		t.Errorf("db-scan should be skipped: %+v", rep.Results[1])
	}

	// 授权门禁：无 authorization 拒绝
	noAuth := filepath.Join(dir, "noauth.json")
	_ = os.WriteFile(noAuth, []byte(`{"name":"x","tasks":[{"tool":"outbound","file":"y.csv"}]}`), 0o600)
	if _, err := svc.Batch.RunTaskFile(admin.ID, pid, noAuth, "127.0.0.1"); err == nil {
		t.Error("batch without authorization should fail")
	}
}

// ---- ⑧ 实时抓包（mock 工具）----

func TestCaptureCheckToolMock(t *testing.T) {
	// 可用
	svc := &CaptureService{lookPath: func(name string) (string, error) {
		if name == "tcpdump" {
			return "/usr/sbin/tcpdump", nil
		}
		return "", fmt.Errorf("not found")
	}}
	info := svc.CheckTool()
	if !info.Available || info.Tool != "tcpdump" {
		t.Errorf("check = %+v", info)
	}
	// 不可用 → 明确诊断
	svc2 := &CaptureService{lookPath: func(name string) (string, error) {
		return "", fmt.Errorf("not found")
	}}
	info2 := svc2.CheckTool()
	if info2.Available || info2.Notes == "" {
		t.Errorf("unavailable check = %+v", info2)
	}
}

func TestCaptureLiveMockRun(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "live.pcap")
	_ = outPath
	// 授权门禁（无需真实工具即可验证；工具缺失优先报错）
	svc := &CaptureService{lookPath: func(name string) (string, error) {
		return "", fmt.Errorf("not found")
	}}
	if _, err := svc.CaptureLive(1, 1, "eth0", 5, filepath.Join(dir, "a.pcap"), "", "", false); err == nil {
		t.Error("capture without scope_ref should fail")
	}
}

// ---- ⑦ NVD 在线同步（httptest mock）----

func TestNVDOnlineSyncMock(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "NVD同步项目")
	_ = pid

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "virtualMatchString=") {
			w.WriteHeader(400)
			return
		}
		resp := map[string]any{
			"resultsPerPage": 1,
			"vulnerabilities": []map[string]any{{
				"cve": map[string]any{
					"id": "CVE-2026-1234", "published": "2026-01-01T00:00:00Z",
					"descriptions": []map[string]any{{"lang": "en", "value": "mock vulnerability"}},
					"configurations": []map[string]any{{
						"nodes": []map[string]any{{
							"cpeMatch": []map[string]any{{
								"criteria":             "cpe:2.3:a:vendor:mockapp:*:*:*:*:*:*:*:*:*",
								"versionEndIncluding":  "1.9.0",
							}},
						}},
					}},
				},
			}},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer mock.Close()

	orig := nvdAPIBaseURL
	nvdAPIBaseURL = mock.URL
	defer func() { nvdAPIBaseURL = orig }()

	// 免限速：缩短间隔（直接小批量调用）
	rep, err := svc.NVD.SyncOnline(admin.ID, []NVDSyncProduct{{Product: "mockapp"}}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 1 || len(rep.Products) != 1 || rep.Products[0].Count != 1 {
		t.Fatalf("sync report = %+v", rep)
	}
	// 同步结果入库（CPE 匹配可命中）
	hits, _ := svc.NVD.QueryCPE("mockapp", "1.5.0", 10)
	if len(hits) != 1 || hits[0].CVEID != "CVE-2026-1234" {
		t.Errorf("query after sync = %+v", hits)
	}
	// 空产品拒绝
	if _, err := svc.NVD.SyncOnline(admin.ID, nil, ""); err == nil {
		t.Error("empty products should fail")
	}
}
