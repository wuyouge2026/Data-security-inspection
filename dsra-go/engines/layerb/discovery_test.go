package layerb

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dsra-go/engines/layera"
)

// startListener 启动本地 TCP 监听（可选发送 banner）。
func startListener(t *testing.T, banner string) (addr string, port int, closeFn func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			if banner != "" {
				_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
				_, _ = conn.Write([]byte(banner))
			}
			_ = conn.Close()
		}
	}()
	return l.Addr().String(), l.Addr().(*net.TCPAddr).Port, func() { _ = l.Close() }
}

// TestDiscoveryLoopback 回环靶场：开放端口被发现、关闭端口不误报。
func TestDiscoveryLoopback(t *testing.T) {
	_, port, closeFn := startListener(t, "")
	defer closeFn()
	hosts := []string{"127.0.0.1"}
	ports := []int{port, 1} // 1 号端口通常关闭
	res, err := Discover(context.Background(), hosts, ports, nil, 8,
		500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 1 {
		t.Fatalf("assets = %d, want 1", len(res.Assets))
	}
	a := res.Assets[0]
	if a.IP != "127.0.0.1" || len(a.Services) != 1 || a.Services[0].Port != port {
		t.Errorf("asset = %+v", a)
	}
	if res.HostsScanned != 1 || res.DurationMS < 0 {
		t.Errorf("result meta = %+v", res)
	}
}

// TestDiscoveryBannerSensitive banner 敏感检测：服务回包携带身份证号 → SENS-IDCARD 命中。
func TestDiscoveryBannerSensitive(t *testing.T) {
	rulesDir := filepath.Join("..", "..", "..", "rules")
	if _, err := os.Stat(filepath.Join(rulesDir, "sensitive_patterns.json")); err != nil {
		t.Skip("rules dir not reachable")
	}
	// 注意：身份证须为校验位合法样本（11010519491231002X，校验码 X），否则校验器拒绝
	_, port, closeFn := startListener(t, "fake-banner 身份证 11010519491231002X end")
	defer closeFn()
	res, err := Discover(context.Background(), []string{"127.0.0.1"}, []int{port}, nil, 8,
		500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 1 || len(res.Assets[0].Services) != 1 {
		t.Fatalf("assets = %+v", res.Assets)
	}
	banner := res.Assets[0].Services[0].Banner
	if !strings.Contains(banner, "11010519491231002X") {
		t.Fatalf("banner not captured: %q", banner)
	}
	// 层次 A 规则单源扫描
	hits := layera.ScanSensitiveText(banner, rulesDir)
	found := false
	for _, h := range hits {
		if h.PatternID == "SENS-IDCARD" && h.Count == 1 {
			found = true
		}
	}
	if !found {
		t.Errorf("SENS-IDCARD hit missing: %+v", hits)
	}
}

// TestParseTargets 目标解析：CIDR 枚举/去重/越界拒绝/非法拒绝。
func TestParseTargets(t *testing.T) {
	hosts, err := ParseTargets("192.168.1.0/30, 127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// /30 跳过网络与广播 → 2 个 + 回环 = 3
	if len(hosts) != 3 {
		t.Errorf("hosts = %v, want 3 (192.168.1.1/2 + 127.0.0.1)", hosts)
	}
	if _, err := ParseTargets("10.0.0.0/8"); err == nil {
		t.Error("/8 should exceed host cap")
	}
	if _, err := ParseTargets("not-an-ip"); err == nil {
		t.Error("invalid ip should fail")
	}
	if _, err := ParseTargets("2001:db8::1"); err != nil {
		t.Errorf("IPv6 single address should parse: %v", err)
	}
}

// TestCancel 取消：长超时扫描在取消后快速返回。
func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := Discover(ctx, []string{"127.0.0.1"},
			[]int{1, 2, 3, 4, 5, 6, 7, 8}, nil, 1, 5*time.Second, nil)
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil && !strings.Contains(err.Error(), "canceled") {
			t.Errorf("unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("scan did not return after cancel")
	}
}
