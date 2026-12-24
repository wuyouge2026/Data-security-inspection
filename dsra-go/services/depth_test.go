package services

// depth_test.go —— 深度工具链服务端到端测试（引擎执行 → 证据草批持久化 → 复核链路）。

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dsra-go/core"
	"dsra-go/models"
	"dsra-go/repositories"
)

func mustOpenServices(t *testing.T, dbPath string) *Services {
	t.Helper()
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令（审计修复 #4 后默认随机）
	db, err := core.MustOpen(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	svc := New(db)
	if err := svc.Bootstrap(filepath.Dir(dbPath)); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	return svc
}

func loginAdmin(t *testing.T, svc *Services) *models.User {
	t.Helper()
	u, err := svc.Auth.Login("admin", "admin123", "127.0.0.1")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	return u
}

func mustCreateProject(t *testing.T, svc *Services, userID int64, name string) int64 {
	t.Helper()
	pid, err := svc.Projects.Create(userID, name, "测试单位", "127.0.0.1")
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	return pid
}

func writeDepthFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDepthServiceRunAll(t *testing.T) {
	t.Setenv("DSRA_RULES_DIR", "../../rules")
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "depth.db")
	svc := mustOpenServices(t, dbPath)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "深度核查项目")

	// ---- threat_detect：端口扫描事件 + SQLi 载荷 ----
	var events []string
	for p := 1; p <= 25; p++ {
		events = append(events, `{"ts":`+itoa2(p)+`,"src_ip":"10.0.0.66","dst_ip":"10.0.0.1","dst_port":`+itoa2(p)+`}`)
	}
	events = append(events, `{"ts":99,"src_ip":"10.0.0.70","dst_ip":"10.0.0.1","dst_port":80,"payload":"GET /api/x?id=1' or '1'='1 HTTP/1.1"}`)
	threatFile := writeDepthFile(t, dir, "events.json",
		"["+strings.Join(events, ",\n")+"]")
	importID, count, err := svc.Depth.Run(admin.ID, pid, "threat_detect", threatFile, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if importID <= 0 || count < 2 {
		t.Fatalf("threat: importID=%d findings=%d", importID, count)
	}
	findings, _ := svc.EvidenceImports.ListFindings(pid, importID, "")
	ruleSet := map[string]bool{}
	for _, f := range findings {
		ruleSet[f.RuleID] = true
	}
	if !ruleSet["IDS-WIN-PORTSCAN"] || !ruleSet["IDS-SQLI"] {
		t.Errorf("threat findings missing: %+v", ruleSet)
	}

	// ---- outbound_check ----
	outboundFile := writeDepthFile(t, dir, "conn.csv",
		"src_ip,dst_ip,port,app\n10.0.0.1,8.8.8.8,53,dns\n10.0.0.2,52.95.255.1,443,s3\n10.0.0.3,10.0.0.9,445,smb\n")
	importID2, count2, err := svc.Depth.Run(admin.ID, pid, "outbound_check", outboundFile, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if count2 < 2 {
		t.Fatalf("outbound findings = %d, want >=2（两条出境）", count2)
	}
	f2, _ := svc.EvidenceImports.ListFindings(pid, importID2, "")
	hasHighRisk := false
	for _, f := range f2 {
		if f.RuleID == "OB-HIGH-RISK-REGION" {
			hasHighRisk = true
		}
	}
	if !hasHighRisk {
		t.Errorf("high risk region finding missing: %+v", f2)
	}

	// ---- api_inventory ----
	apiFile := writeDepthFile(t, dir, "apis.txt",
		"# 注释行\nDELETE /api/user/{id}?token=x\nGET /health\n")
	importID3, count3, err := svc.Depth.Run(admin.ID, pid, "api_inventory", apiFile, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if importID3 <= 0 || count3 != 2 {
		t.Fatalf("api inventory: findings = %d, want 2", count3)
	}

	// ---- pcap_analyze ----
	frame := buildSimpleHTTPFrame(t, "10.0.0.5", "93.184.216.34", 50001, 80,
		"GET /api/user?id=1'+or+'1'='1 HTTP/1.1\r\nHost: x\r\n\r\n")
	pc := buildPcapContainer(t, [][]byte{frame})
	pcapFile := writeDepthFile(t, dir, "capture.pcap", pc)
	importID4, count4, err := svc.Depth.Run(admin.ID, pid, "pcap_analyze", pcapFile, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if importID4 <= 0 || count4 < 1 {
		t.Fatalf("pcap: findings = %d, want >=1", count4)
	}

	// ---- 审计留痕 ----
	logs, _, _ := svc.Audits.Query(repositories.QueryLogQuery{PageSize: 100, OpType: "深度核查"})
	if len(logs) < 4 {
		t.Errorf("audit logs = %d, want >=4", len(logs))
	}

	// ---- 未知引擎拒绝 ----
	if _, _, err := svc.Depth.Run(admin.ID, pid, "no-such-engine", threatFile, "127.0.0.1"); err == nil {
		t.Error("unknown engine should fail")
	}
}

// ---- 构造 helper（services 测试内联 pcap 构造，与 engines/depth 测试独立）----

func buildSimpleHTTPFrame(t *testing.T, srcIP, dstIP string, sport, dport int, payload string) []byte {
	t.Helper()
	tcp := []byte{byte(sport >> 8), byte(sport), byte(dport >> 8), byte(dport),
		0, 0, 0, 100, 0, 0, 0, 1, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0}
	tcp = append(tcp, payload...)
	src := mustIP4(t, srcIP)
	dst := mustIP4(t, dstIP)
	totalLen := 20 + len(tcp)
	ip := []byte{0x45, 0x00, byte(totalLen >> 8), byte(totalLen), 0, 1, 0, 0, 64, 6, 0, 0}
	ip = append(ip, src...)
	ip = append(ip, dst...)
	ip = append(ip, tcp...)
	frame := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0x08, 0x00}
	return append(frame, ip...)
}

func buildPcapContainer(t *testing.T, frames [][]byte) string {
	t.Helper()
	out := []byte{}
	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(gh[20:], 1)
	out = append(out, gh[:]...)
	for _, f := range frames {
		var rh [16]byte
		binary.LittleEndian.PutUint32(rh[8:], uint32(len(f)))
		binary.LittleEndian.PutUint32(rh[12:], uint32(len(f)))
		out = append(out, rh[:]...)
		out = append(out, f...)
	}
	return string(out)
}

func mustIP4(t *testing.T, s string) []byte {
	t.Helper()
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		t.Fatalf("bad ip %q", s)
	}
	out := make([]byte, 4)
	for i, p := range parts {
		v := 0
		for _, ch := range p {
			v = v*10 + int(ch-'0')
		}
		out[i] = byte(v)
	}
	return out
}

func itoa2(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	if neg {
		return "-" + string(digits)
	}
	return string(digits)
}
