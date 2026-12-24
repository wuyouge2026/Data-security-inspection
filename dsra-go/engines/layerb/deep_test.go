package layerb

// deep_test.go —— 深度检测（D2/D3/D5/D6）单元与回环靶场测试。
//
// 靶场策略：本地 TCP listener 模拟 MySQL 握手 / SSH banner / Redis 服务 /
// 静默服务，验证内容特征解析与主动探测产出口径与 Python layerb_engine 一致。

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// mysqlHandshakePacket 构造 MySQL 服务器握手包（长度头 + 序号 + 协议版本 0x0a + 版本串 + \0）。
func mysqlHandshakePacket(version string) []byte {
	body := append([]byte{0x0a}, append([]byte(version), 0x00)...)
	body = append(body, bytes.Repeat([]byte{0x01}, 20)...) // 后续握手参数（不影响解析）
	hdr := []byte{byte(len(body)), 0x00, 0x00, 0x00}       // 简化长度头（首字节足够测试）
	return append(hdr, body...)
}

func startRawServer(t *testing.T, handler func(c net.Conn)) (addr string, port int, closeFn func()) {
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
			go handler(conn)
		}
	}()
	return l.Addr().String(), l.Addr().(*net.TCPAddr).Port, func() { _ = l.Close() }
}

// TestParseServiceBannerMySQL D2：MySQL 内容特征优先（端口无关识别）。
func TestParseServiceBannerMySQL(t *testing.T) {
	pkt := mysqlHandshakePacket("8.0.33")
	svc, ver := ParseServiceBanner(33123, pkt, "unknown") // 非常规端口
	if svc != "mysql" || ver != "8.0.33" {
		t.Errorf("mysql handshake on odd port: svc=%q ver=%q, want mysql/8.0.33", svc, ver)
	}
	svc, ver = ParseServiceBanner(3306, pkt, "mysql")
	if svc != "mysql" || ver != "8.0.33" {
		t.Errorf("mysql handshake on 3306: svc=%q ver=%q", svc, ver)
	}
	// \A\x0a 前缀（无长度头）同样识别
	pkt2 := append([]byte{0x0a}, append([]byte("5.7.40-log"), 0x00)...)
	if _, ver := ParseServiceBanner(3307, pkt2, "unknown"); ver != "5.7.40-log" {
		t.Errorf("bare 0x0a prefix: ver=%q", ver)
	}
	// 非数字版本串：结构特征不匹配（3306 端口宽松回退与 Python _MYSQL_VERSION_RE 口径一致地命中）
	pkt3 := append([]byte{0x00, 0x0a}, []byte("abc\x00")...)
	if _, ver := ParseServiceBanner(3306, pkt3, "mysql"); ver != "abc" {
		t.Errorf("3306 loose fallback should hit %q (python parity), got %q", "abc", ver)
	}
	// 非 3306 端口上，结构不匹配且无端口推断 → 版本空
	if _, ver := ParseServiceBanner(9999, pkt3, "unknown"); ver != "" {
		t.Errorf("non-3306 non-digit should be empty, got %q", ver)
	}
}

// TestParseServiceBannerSSHFTPHTTP D2：SSH/FTP/HTTP 指纹。
func TestParseServiceBannerSSHFTPHTTP(t *testing.T) {
	if svc, ver := ParseServiceBanner(22, []byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"), "unknown"); svc != "ssh" || ver != "OpenSSH_8.9p1" {
		t.Errorf("ssh: %q/%q", svc, ver)
	}
	if svc, ver := ParseServiceBanner(21, []byte("220 vsftpd 3.0.5 ready\r\n"), "ftp"); svc != "ftp" || ver != "vsftpd" {
		t.Errorf("ftp: %q/%q", svc, ver)
	}
	if svc, ver := ParseServiceBanner(80, []byte("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n"), "http"); svc != "http" || ver != "nginx/1.24.0" {
		t.Errorf("http: %q/%q", svc, ver)
	}
	if _, ver := ParseServiceBanner(25, []byte("421 too busy\r\n"), "smtp"); ver != "" {
		t.Errorf("non-220 should not match: %q", ver)
	}
}

// TestRedisUnauthProbe D3 靶场：+PONG → fail finding；NOAUTH → 不产出。
func TestRedisUnauthProbe(t *testing.T) {
	// 靶场 1：无认证（PING → +PONG）
	_, port, closeFn := startRawServer(t, func(c net.Conn) {
		buf := make([]byte, 32)
		if n, err := c.Read(buf); err == nil && n > 0 && bytes.HasPrefix(buf[:n], []byte("PING")) {
			_, _ = c.Write([]byte("+PONG\r\n"))
		}
		_ = c.Close()
	})
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+itoa(port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if f := RedisUnauthProbe(conn); f == nil || f.RuleID != "LB-REDIS-UNAUTH" ||
		f.Verdict != "fail" || f.Severity != "high" {
		t.Errorf("unauth probe = %+v, want LB-REDIS-UNAUTH/fail/high", f)
	}
	conn.Close()
	closeFn()

	// 靶场 2：已启用认证（PING → -NOAUTH ...）
	_, port2, closeFn2 := startRawServer(t, func(c net.Conn) {
		buf := make([]byte, 32)
		if n, err := c.Read(buf); err == nil && n > 0 {
			_, _ = c.Write([]byte("-NOAUTH Authentication required.\r\n"))
		}
		_ = c.Close()
	})
	conn2, err := net.DialTimeout("tcp", "127.0.0.1:"+itoa(port2), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if f := RedisUnauthProbe(conn2); f != nil {
		t.Errorf("NOAUTH should not produce finding, got %+v", f)
	}
	conn2.Close()
	closeFn2()
}

// TestDiscoverDeepRedisLoopback 回环靶场：standard 级扫描发现未授权 Redis。
func TestDiscoverDeepRedisLoopback(t *testing.T) {
	_, port, closeFn := startRawServer(t, func(c net.Conn) {
		// 静默服务：先被动读（预期超时），收到 PING 回 +PONG
		_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		buf := make([]byte, 64)
		if n, err := c.Read(buf); err == nil && n > 0 && bytes.HasPrefix(buf[:n], []byte("PING")) {
			_, _ = c.Write([]byte("+PONG\r\n"))
		}
		_ = c.Close()
	})
	defer closeFn()
	res, err := DiscoverDeep(context.Background(), []string{"127.0.0.1"}, []int{port}, nil, 4,
		300*time.Millisecond, nil, ProbeStandard)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.ActiveFindings {
		if f.RuleID == "LB-REDIS-UNAUTH" && f.Host == "127.0.0.1" && f.Port == port {
			found = true
		}
	}
	if !found {
		t.Errorf("LB-REDIS-UNAUTH missing: %+v", res.ActiveFindings)
	}
}

// TestDiscoverDeepSilentHTTPStandard HTTP 服务（8080 口径，Python 行为对齐）standard 级注入 GET 获取 Server 头（D6）。
func TestDiscoverDeepSilentHTTPStandard(t *testing.T) {
	// HTTP 指纹注入仅对 PORT_SERVICE 口径中的 http 端口生效（80/8080）；
	// 本地 8080 被占用时跳过（CI/开发机可能有其他服务）。
	l, err := net.Listen("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Skip("port 8080 busy, skip http fingerprint loopback")
	}
	port := 8080
	go func() {
		for {
			c, aerr := l.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				buf := make([]byte, 512)
				_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
				if n, rerr := c.Read(buf); rerr == nil && n > 0 && bytes.Contains(buf[:n], []byte("GET /")) {
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nServer: testhttpd/1.2.3\r\nContent-Length: 0\r\n\r\n"))
				}
				_ = c.Close()
			}(c)
		}
	}()
	defer func() { _ = l.Close() }()
	res, err := DiscoverDeep(context.Background(), []string{"127.0.0.1"}, []int{port}, nil, 4,
		300*time.Millisecond, nil, ProbeStandard)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 1 || len(res.Assets[0].Services) != 1 {
		t.Fatalf("assets = %+v", res.Assets)
	}
	svc := res.Assets[0].Services[0]
	if svc.Type != "http" || svc.Version != "testhttpd/1.2.3" {
		t.Errorf("http fingerprint: type=%q ver=%q, want http/testhttpd/1.2.3", svc.Type, svc.Version)
	}
	if len(res.ServiceVersions) != 1 || res.ServiceVersions[0].Version != "testhttpd/1.2.3" {
		t.Errorf("service_versions = %+v", res.ServiceVersions)
	}
}

// TestDiscoverDeepPassiveNoInject passive 级：静默服务不发任何数据（连接读完即关）。
func TestDiscoverDeepPassiveNoInject(t *testing.T) {
	gotWrite := make(chan int, 8)
	_, port, closeFn := startRawServer(t, func(c net.Conn) {
		n, _ := io.Copy(io.Discard, c) // 服务端读到的字节数
		gotWrite <- int(n)
		_ = c.Close()
	})
	defer closeFn()
	_, err := DiscoverDeep(context.Background(), []string{"127.0.0.1"}, []int{port}, nil, 4,
		300*time.Millisecond, nil, ProbePassive)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-gotWrite:
		if n != 0 {
			t.Errorf("passive level injected %d bytes, want 0", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no connection observed")
	}
}

// TestNormalizeProbeLevel 级别归一（非法回退 standard，与 Python 一致）。
func TestNormalizeProbeLevel(t *testing.T) {
	cases := map[string]string{
		"passive": "passive", "standard": "standard", "deep": "deep",
		"": "standard", "nonsense": "standard",
	}
	for in, want := range cases {
		if got := NormalizeProbeLevel(in); got != want {
			t.Errorf("NormalizeProbeLevel(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestTLSCertProbeBadTarget TLS 探测：非 TLS 服务/不可达目标安静降级（不 panic、不产出）。
func TestTLSCertProbeBadTarget(t *testing.T) {
	_, port, closeFn := startRawServer(t, func(c net.Conn) { _ = c.Close() })
	defer closeFn()
	if f := TLSCertProbe("127.0.0.1", port, 300*time.Millisecond, time.Now()); f != nil {
		t.Errorf("plain TCP should not produce TLS findings: %+v", f)
	}
	if f := TLSCertProbe("127.0.0.1", 1, 200*time.Millisecond, time.Now()); f != nil {
		t.Errorf("unreachable should not produce TLS findings: %+v", f)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
