package layerb

// deepprobe.go —— 层次 B 深度检测（对齐 Python layerb_engine.py D1~D6 口径）：
//
//	D2 服务握手解析：MySQL 内容特征优先（协议头 0x0a + 数字版本串，端口无关）/
//	              SSH banner / FTP·SMTP 220 行 / HTTP Server 头
//	D3 Redis 未授权检测：PING → +PONG 即无认证（单行、非破坏性，standard 级）
//	D5 TLS 在线证书检测：443/8443 在线取证书 → 过期/弱密钥/SHA-1 签名（standard 级）
//	D6 服务版本输出：供调用方做 NVD CVE 联动
//
// 侵入性分级（与 Python PROBE_LEVELS 一致）：
//	passive   = 仅被动读取（D1 banner + D2 内容解析 + D4 敏感检测，不发送任何数据）
//	standard  = + 标准协议报文（HTTP GET 指纹 / Redis PING / TLS 握手取证）
//	deep      = 保留扩展（当前与 standard 一致）
//
// 安全约束（继承既有红线）：
//	- 不发送任何攻击载荷，仅标准协议报文与被动读取；
//	- 授权门禁由调用方（services 层 RequiresAuth 引擎契约）控制；
//	- 所有主动探测结果均为草稿证据，须人工复核确认后方可作为评估依据。

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 探测级别常量（Python PROBE_LEVELS 对齐）。
const (
	ProbePassive  = "passive"
	ProbeStandard = "standard"
	ProbeDeep     = "deep"
)

// NormalizeProbeLevel 校验探测级别（非法值回退 standard，与 Python 行为一致）。
func NormalizeProbeLevel(level string) string {
	switch level {
	case ProbePassive, ProbeStandard, ProbeDeep:
		return level
	default:
		return ProbeStandard
	}
}

// TLSPorts D5 在线证书检测端口（standard 级启用）。
var TLSPorts = map[int]bool{443: true, 8443: true}

// activeProbePorts standard 级主动探测涉及端口（Redis PING / HTTP 指纹）。
var activeProbePorts = map[int]bool{6379: true, 80: true, 8080: true}

// riskyPorts 高风险端口清单（finding 定级 medium，与 Python 一致）。
var riskyPorts = map[int]bool{21: true, 23: true, 445: true, 1433: true, 3306: true, 3389: true, 6379: true}

// RedisPingTimeout D3 Redis 探测超时。
const RedisPingTimeout = 1 * time.Second

// TLSHandshakeTimeout D5 TLS 握手超时。
const TLSHandshakeTimeout = 4 * time.Second

// ---------------------------------------------------------------------------
// 结果类型（纯数据，零存储依赖；service 层负责转换入库）
// ---------------------------------------------------------------------------

// ActiveFinding 主动探测产出（草稿判定，须人工复核）。
type ActiveFinding struct {
	RuleID   string `json:"rule_id"`
	ItemCode string `json:"item_code,omitempty"`
	Verdict  string `json:"verdict"` // engines.VerdictFail 等
	Severity string `json:"severity"`
	Title    string `json:"summary"`
	Detail   string `json:"detail,omitempty"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
}

// ServiceVersion 服务版本记录（D6，供 NVD CVE 联动）。
type ServiceVersion struct {
	Service string `json:"service"`
	Version string `json:"version"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
}

// ---------------------------------------------------------------------------
// D2：服务握手/banner 版本解析（内容特征优先，端口无关）
// ---------------------------------------------------------------------------

var (
	sshVersionRe  = regexp.MustCompile(`SSH-[\d.]+-(\S+)`)
	num220Re      = regexp.MustCompile(`^220[ -](\S+)`)
	httpServerRe  = regexp.MustCompile(`(?i)Server:\s*([^\r\n]+)`)
	mysqlVersionRe = regexp.MustCompile(`\x0a([\x20-\x7e]+?)\x00`)
)

// ParseServiceBanner D2：从 banner/握手包提取 (服务类型, 版本)。
// 无法识别时返回端口推断值（service 原样返回，版本空串）。
// MySQL 识别为内容特征优先（\x0a + 数字版本串 + \x00 握手结构），
// 任意端口上的 MySQL 服务均可识别（对齐 Python _MYSQL_HANDSHAKE_RE 语义）。
func ParseServiceBanner(port int, banner []byte, service string) (string, string) {
	if len(banner) == 0 {
		return service, ""
	}
	if bytes.HasPrefix(banner, []byte("SSH-")) {
		if m := sshVersionRe.FindSubmatch(banner); m != nil {
			return "ssh", string(m[1])
		}
		return "ssh", ""
	}
	// MySQL 握手结构特征：\x0a 前缀为 \A 或 \x00（序号字节），随后数字版本串 + \x00
	if v := parseMySQLHandshake(banner); v != "" {
		return "mysql", v
	}
	if port == 3306 {
		if m := mysqlVersionRe.FindSubmatch(banner); m != nil {
			return "mysql", string(m[1])
		}
		return "mysql", ""
	}
	if port == 21 || port == 25 {
		if m := num220Re.FindSubmatch(banner); m != nil {
			return service, string(m[1])
		}
		return service, ""
	}
	if port == 80 || port == 8080 {
		if m := httpServerRe.FindSubmatch(banner); m != nil {
			return "http", strings.TrimSpace(string(m[1]))
		}
		return "http", ""
	}
	return service, ""
}

// parseMySQLHandshake 扫描 \x0a + 数字版本串 + \x00 握手结构。
// 仅在 \x0a 位于开头或前一字节为 \x00（长度头序号）时匹配，对齐 Python 正则语义。
func parseMySQLHandshake(b []byte) string {
	for i := 0; i+2 < len(b); i++ {
		if b[i] != 0x0a {
			continue
		}
		if i != 0 && b[i-1] != 0x00 {
			continue
		}
		if b[i+1] < '0' || b[i+1] > '9' {
			continue
		}
		end := i + 1
		for end < len(b) && b[end] != 0x00 && isVersionChar(b[end]) {
			end++
		}
		if end < len(b) && b[end] == 0x00 && end > i+1 {
			return string(b[i+1 : end])
		}
	}
	return ""
}

func isVersionChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		c == '.' || c == '-' || c == '_'
}

// ---------------------------------------------------------------------------
// D3：Redis 未授权访问探测（standard 级，单行 PING，非破坏性）
// ---------------------------------------------------------------------------

// RedisUnauthProbe 在已建立连接上发送 PING；+PONG 即无认证。
// 已启用认证（NOAUTH/ERR）或超时不产出 finding（与 Python 一致）。
func RedisUnauthProbe(conn net.Conn) *ActiveFinding {
	_ = conn.SetDeadline(time.Now().Add(RedisPingTimeout))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return nil
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return nil
	}
	reply := buf[:n]
	if bytes.HasPrefix(reply, []byte("+PONG")) {
		return &ActiveFinding{
			RuleID:   "LB-REDIS-UNAUTH",
			Verdict:  "fail",
			Severity: "high",
			Title:    "Redis 未授权访问",
			Detail: "Redis 服务未启用认证（PING 无需 AUTH 即响应 +PONG），" +
				"存在未授权数据读取/写入风险；建议启用 requirepass 并绑定内网地址。",
		}
	}
	// NOAUTH / ERR = 已启用认证，不产出 finding
	return nil
}

// ---------------------------------------------------------------------------
// HTTP 指纹注入（standard 级：无 Server 头时注入一条标准 GET）
// ---------------------------------------------------------------------------

// HTTPServerProbe 发送标准 GET 请求并从响应头提取 Server 版本。
func HTTPServerProbe(conn net.Conn, readTimeout time.Duration) string {
	_ = conn.SetDeadline(time.Now().Add(readTimeout))
	if _, err := conn.Write([]byte("GET / HTTP/1.0\r\nHost: probe\r\n\r\n")); err != nil {
		return ""
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}
	if m := httpServerRe.FindSubmatch(buf[:n]); m != nil {
		return strings.TrimSpace(string(m[1]))
	}
	return ""
}

// ---------------------------------------------------------------------------
// D5：TLS 在线证书检测（standard 级：443/8443 取证书 → 过期/弱密钥/SHA-1）
// ---------------------------------------------------------------------------

// insecureProbeTLSConfig 检测专用 TLS 配置（审计修复 #7 隔离封装）：
// InsecureSkipVerify 是证书解析类探测的固有需求（只取证书字段，不校验链），
// 封装为私有函数防止该配置被复制到任何业务 HTTP/TLS 客户端。
// 调用方仅限本文件 TLSCertProbe；如需业务请求请使用默认 tls.Config。
func insecureProbeTLSConfig() *tls.Config {
	return &tls.Config{
		// nolint: 检测用途，不校验服务器证书链（仅取证书解析）
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	}
}

// TLSCertProbe 在线获取证书并产出草稿 finding（对齐 Python _tls_cert_probe 三条规则）。
func TLSCertProbe(ip string, port int, dialTimeout time.Duration, now time.Time) []ActiveFinding {
	dialer := &net.Dialer{Timeout: dialTimeout}
	conn, err := tls.DialWithDialer(dialer, "tcp",
		net.JoinHostPort(ip, strconv.Itoa(port)), insecureProbeTLSConfig())
	if err != nil {
		return nil
	}
	_ = conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil
	}
	leaf := certs[0]

	var findings []ActiveFinding
	certText := fmt.Sprintf("证书有效期至 %s，签名算法 %s",
		leaf.NotAfter.Format("2006-01-02 15:04:05"), sigAlgName(leaf.SignatureAlgorithm))

	if now.After(leaf.NotAfter) {
		findings = append(findings, ActiveFinding{
			RuleID:   "LB-TLS-CERT-EXPIRED",
			Verdict:  "fail",
			Severity: "high",
			Title:    "TLS 证书已过期",
			Detail:   fmt.Sprintf("端口 %d 服务证书已过期（%s）。", port, certText),
		})
	}
	if bits := publicKeyBits(leaf); bits > 0 && bits < 2048 {
		findings = append(findings, ActiveFinding{
			RuleID:   "LB-TLS-KEY-WEAK",
			Verdict:  "fail",
			Severity: "medium",
			Title:    "TLS 证书密钥强度不足",
			Detail:   fmt.Sprintf("证书公钥强度 %d bits（<2048），存在弱密钥风险。", bits),
		})
	}
	if isSHA1Signature(leaf.SignatureAlgorithm) {
		findings = append(findings, ActiveFinding{
			RuleID:   "LB-TLS-SIG-SHA1",
			Verdict:  "fail",
			Severity: "medium",
			Title:    "TLS 证书使用 SHA-1 签名",
			Detail:   fmt.Sprintf("证书签名算法为 SHA-1（%s），已不安全。", certText),
		})
	}
	if len(findings) > 0 {
		// 附加完整证书信息便于人工复核（对齐 Python 尾注行为）
		last := findings[len(findings)-1]
		last.Detail += "；" + certText
		findings[len(findings)-1] = last
	}
	return findings
}

func sigAlgName(a x509.SignatureAlgorithm) string {
	if s := a.String(); s != "" {
		return s
	}
	return "未知"
}

func isSHA1Signature(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

// publicKeyBits 证书公钥强度（bits）；未知类型返回 0（不判弱）。
func publicKeyBits(cert *x509.Certificate) int {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen()
	case *ecdsa.PublicKey:
		return key.Curve.Params().BitSize
	default:
		return 0
	}
}

// ---------------------------------------------------------------------------
// DiscoverDeep：并发端口发现 + D1~D6 深度探测（DiscoverDeep 为完整实现）
// ---------------------------------------------------------------------------

// deepJob 单个探测任务。
type deepJob struct {
	host string
	port int
}

// DiscoverDeep 深度版并发扫描（probeLevel 控制侵入性，见文件头说明）。
func DiscoverDeep(ctx context.Context, hosts []string, ports []int,
	whitelist SuppressMatcher, concurrency int, dialTimeout time.Duration,
	progress func(done, total int), probeLevel string) (*DiscoveryResult, error) {

	probeLevel = NormalizeProbeLevel(probeLevel)
	if len(ports) == 0 {
		for p := range CommonPorts() {
			ports = append(ports, p)
		}
		sort.Ints(ports)
	}
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	start := time.Now()
	res := &DiscoveryResult{HostsTotal: len(hosts) * len(ports)}

	jobs := make(chan deepJob)
	var mu sync.Mutex
	assetsByHost := map[string]*DiscoveredAsset{}
	var suppressedHosts = map[string]bool{}
	doneCount := 0

	worker := func() {
		for {
			select {
			case <-ctx.Done():
				return
			case j, ok := <-jobs:
				if !ok {
					return
				}
				mu.Lock()
				doneCount++
				done := doneCount
				mu.Unlock()
				if progress != nil && done%32 == 0 {
					progress(done, res.HostsTotal)
				}
				if whitelist != nil && whitelist.SuppressIP(j.host) {
					mu.Lock()
					suppressedHosts[j.host] = true
					mu.Unlock()
					continue
				}
				if whitelist != nil && whitelist.SuppressPort(j.host, j.port) {
					continue
				}
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(j.host, strconv.Itoa(j.port)), dialTimeout)
				if err != nil {
					continue // 端口未开放/不可达
				}

				// D1：banner 被动读取（不发送任何数据，非破坏性；所有级别）
				rawBanner := []byte{}
				_ = conn.SetReadDeadline(time.Now().Add(BannerReadTimeout))
				buf := make([]byte, MaxBannerBytes)
				if n, rerr := conn.Read(buf); rerr == nil && n > 0 {
					rawBanner = append([]byte{}, buf[:n]...)
				}
				banner := strings.TrimSpace(strings.ReplaceAll(
					strings.ReplaceAll(string(rawBanner), "\r", " "), "\n", " "))

				// D2：服务识别与版本解析（内容特征，纯被动；所有级别）
				service, version := ParseServiceBanner(j.port, rawBanner, serviceType(j.port))

				// D3/D5/HTTP 指纹：standard/deep 级启用主动探测（标准协议报文）
				if probeLevel == ProbeStandard || probeLevel == ProbeDeep {
					// 注："tcp" 为 Go 版未知服务标记（Python 口径为 "unknown"）——静默服务均尝试 PING
					if j.port == 6379 || (len(rawBanner) == 0 && service == "tcp") {
						// Redis PING：固定端口或“静默服务”均尝试（单行、非破坏性）
						if f := RedisUnauthProbe(conn); f != nil {
							f.Host, f.Port = j.host, j.port
							mu.Lock()
							res.ActiveFindings = append(res.ActiveFindings, *f)
							mu.Unlock()
						}
					} else if service == "http" && version == "" {
						// HTTP 服务未带 Server 头时注入一条标准 GET 获取指纹
						if v := HTTPServerProbe(conn, dialTimeout+500*time.Millisecond); v != "" {
							version = v
						}
					}
				}
				_ = conn.Close()

				// D5：TLS 在线证书检测（独立 TLS 握手，standard/deep 级）
				if (probeLevel == ProbeStandard || probeLevel == ProbeDeep) && TLSPorts[j.port] {
					if f := TLSCertProbe(j.host, j.port, dialTimeout, time.Now()); f != nil {
						mu.Lock()
						for i := range f {
							f[i].Host, f[i].Port = j.host, j.port
						}
						res.ActiveFindings = append(res.ActiveFindings, f...)
						mu.Unlock()
					}
				}

				mu.Lock()
				a := assetsByHost[j.host]
				if a == nil {
					a = &DiscoveredAsset{IP: j.host}
					assetsByHost[j.host] = a
				}
				svc := DiscoveredService{Port: j.port, Type: service, Banner: banner, Version: version}
				a.Services = append(a.Services, svc)
				if version != "" {
					res.ServiceVersions = append(res.ServiceVersions, ServiceVersion{
						Service: service, Version: version, Host: j.host, Port: j.port,
					})
				}
				mu.Unlock()
			}
		}
	}

	nWorkers := concurrency
	if nWorkers > len(ports)*len(hosts) {
		nWorkers = len(ports) * len(hosts)
	}
	if nWorkers < 1 {
		nWorkers = 1
	}
	var wg sync.WaitGroup
	for i := 0; i < nWorkers; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); worker() }()
	}
feed:
	for _, h := range hosts {
		for _, port := range ports {
			select {
			case <-ctx.Done():
				break feed
			case jobs <- deepJob{host: h, port: port}:
			}
		}
	}
	close(jobs)
	wg.Wait()

	res.HostsScanned = len(hosts)
	res.Suppressed = len(suppressedHosts)
	for _, a := range assetsByHost {
		sort.Slice(a.Services, func(i, j int) bool { return a.Services[i].Port < a.Services[j].Port })
		res.Assets = append(res.Assets, *a)
	}
	sort.Slice(res.Assets, func(i, j int) bool { return res.Assets[i].IP < res.Assets[j].IP })
	sort.Slice(res.ServiceVersions, func(i, j int) bool {
		if res.ServiceVersions[i].Host != res.ServiceVersions[j].Host {
			return res.ServiceVersions[i].Host < res.ServiceVersions[j].Host
		}
		return res.ServiceVersions[i].Port < res.ServiceVersions[j].Port
	})
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}
