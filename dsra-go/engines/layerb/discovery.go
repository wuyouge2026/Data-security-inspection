// Package layerb 实现层次 B 主动核查引擎（F2 融合阶段二）。
//
// 资产发现引擎（移植自工具箱 asset_discovery 语义，Go 并发实现）：
//   - 目标解析：IPv4/IPv6 单地址 + IPv4 CIDR 网段（总量上限保护）；
//   - 并发端口识别：常见数据库/Web 端口 + 自定义端口；
//   - banner 被动读取（不注入请求，非破坏性）+ 敏感模式扫描（与层次 A 规则单源）；
//   - 白名单抑制（ip/port 匹配 + 命中计数回调）；
//
// 约束（继承既有红线）：RequiresAuth=true——主动核查必须在授权范围内执行；
// 引擎零 UI/存储依赖；结果仅为草稿证据，须人工复核。
package layerb

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"dsra-go/engines"
	"dsra-go/engines/layera"
)

// CommonPorts 常见数据库/Web 服务端口 → 服务类型。
func CommonPorts() map[int]string {
	return map[int]string{
		3306: "mysql", 5432: "postgresql", 1521: "oracle", 27017: "mongodb",
		6379: "redis", 1433: "mssql", 50000: "db2",
		80: "http", 443: "https", 8080: "http", 8443: "https",
	}
}

// DefaultConcurrency / DefaultDialTimeout / BannerReadTimeout 扫描参数默认值。
const (
	DefaultConcurrency  = 128
	DefaultDialTimeout  = 800 * time.Millisecond
	BannerReadTimeout   = 500 * time.Millisecond
	MaxBannerBytes      = 512
	MaxTotalHosts       = 4096
)

// SuppressMatcher 白名单抑制接口（服务层实现，命中回调用于计数）。
type SuppressMatcher interface {
	SuppressIP(ip string) bool
	SuppressPort(ip string, port int) bool
}

// DiscoveredService 开放服务。
type DiscoveredService struct {
	Port      int      `json:"port"`
	Type      string   `json:"type"`
	Banner    string   `json:"banner,omitempty"`
	Version   string   `json:"version,omitempty"` // D6 服务版本（深度检测，供 NVD 联动）
	Sensitive []layera.SensitiveHit `json:"sensitive,omitempty"`
}

// DiscoveredAsset 发现的资产。
type DiscoveredAsset struct {
	IP       string             `json:"ip"`
	Services []DiscoveredService `json:"services"`
}

// DiscoveryResult 扫描结果。
type DiscoveryResult struct {
	Assets          []DiscoveredAsset `json:"assets"`
	HostsTotal      int               `json:"hosts_total"`
	HostsScanned    int               `json:"hosts_scanned"`
	Suppressed      int               `json:"suppressed"`
	DurationMS      int64             `json:"duration_ms"`
	// 深度检测产出（D3/D5/D6；probeLevel=passive 时为空）
	ActiveFindings  []ActiveFinding   `json:"active_findings,omitempty"`
	ServiceVersions []ServiceVersion  `json:"service_versions,omitempty"`
}

// ParseTargets 解析目标串（逗号/空白分隔；支持单 IP 与 IPv4 CIDR）。
// 返回去重排序后的主机地址列表。
func ParseTargets(spec string) ([]string, error) {
	fields := strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == ';'
	})
	seen := map[string]bool{}
	var hosts []string
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if strings.Contains(f, "/") {
			ip, ipnet, err := net.ParseCIDR(f)
			if err != nil {
				return nil, fmt.Errorf("CIDR 解析失败 %q: %w", f, err)
			}
			hosts4 := enumerateIPv4(ipnet)
			if hosts4 == nil {
				// IPv6 网段：仅支持 /128 单地址或极小范围
				if ones, _ := ipnet.Mask.Size(); ones < 120 {
					return nil, fmt.Errorf("IPv6 网段 %q 过大（仅支持 /120 及以上）", f)
				}
				hosts4 = []string{ip.String()}
			}
			for _, h := range hosts4 {
				if !seen[h] {
					seen[h] = true
					hosts = append(hosts, h)
				}
			}
			continue
		}
		if net.ParseIP(f) == nil {
			return nil, fmt.Errorf("非法 IP 地址 %q", f)
		}
		h := net.ParseIP(f).String()
		if !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	if len(hosts) > MaxTotalHosts {
		return nil, fmt.Errorf("目标主机数 %d 超过上限 %d", len(hosts), MaxTotalHosts)
	}
	sort.Strings(hosts)
	return hosts, nil
}

// enumerateIPv4 枚举 IPv4 网段内主机地址（/31、/32 全含；其余跳过网络与广播地址）。
func enumerateIPv4(ipnet *net.IPNet) []string {
	ip4 := ipnet.IP.To4()
	if ip4 == nil {
		return nil // IPv6
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 {
		return nil
	}
	hostBits := 32 - ones
	if hostBits > 16 { // >65536 主机直接拒绝（上限外）
		return nil
	}
	size := 1 << hostBits
	start := binaryToUint32(ip4)
	var out []string
	for i := 0; i < size; i++ {
		if hostBits < 2 {
			// /31 /32 全含
		} else if i == 0 || i == size-1 {
			continue // 网络地址与广播地址
		}
		out = append(out, uint32ToIP(start+uint32(i)).String())
	}
	return out
}

func binaryToUint32(ip net.IP) uint32 {
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

func uint32ToIP(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// Discover 并发端口发现 + banner 敏感检测（passive 兼容别名）。
//
// 等价于 DiscoverDeep(probeLevel=passive)：仅 D1 被动读 + D2 内容解析 + D4 敏感检测，
// 不注入任何数据。深度探测（D3 Redis PING / D5 TLS 在线证书 / HTTP 指纹注入）
// 使用 DiscoverDeep 并传入 ProbeStandard / ProbeDeep。
func Discover(ctx context.Context, hosts []string, ports []int,
	whitelist SuppressMatcher, concurrency int, dialTimeout time.Duration,
	progress func(done, total int)) (*DiscoveryResult, error) {
	return DiscoverDeep(ctx, hosts, ports, whitelist, concurrency, dialTimeout, progress, ProbePassive)
}

func serviceType(port int) string {
	if t, ok := CommonPorts()[port]; ok {
		return t
	}
	return "tcp"
}

// ---------------------------------------------------------------------------
// 引擎契约实现
// ---------------------------------------------------------------------------

// DiscoveryEngine 层次 B 资产发现引擎（D1~D6 深度版）。
type DiscoveryEngine struct {
	Ports      []string // 自定义端口列表（逗号分隔；空 = 常见端口）
	Concurrency int
	ProbeLevel string   // passive | standard | deep（空 = standard）
}

// Spec 引擎描述（主动核查：须授权门禁）。
func (e *DiscoveryEngine) Spec() engines.EngineSpec {
	return engines.EngineSpec{
		ID:           "asset_discovery",
		Layer:        engines.LayerB,
		Version:      "1.1.0",
		Capabilities: []string{"network_scan", "port_discovery", "banner_sensitive",
			"handshake_parse", "redis_unauth", "tls_cert_online"},
		RulesDep:     []string{"sensitive_patterns"},
		RequiresAuth: true,
	}
}

// Run 以引擎契约执行（Target 为 "目标串|端口列表（可空）|探测级别（可空）"）。
func (e *DiscoveryEngine) Run(ctx engines.RunContext) (*engines.EngineResult, error) {
	target, portSpec := ctx.Target, ""
	hosts, err := ParseTargets(target)
	if err != nil {
		return nil, err
	}
	var ports []int
	if portSpec != "" {
		for _, s := range strings.Split(portSpec, ",") {
			if p, perr := strconv.Atoi(strings.TrimSpace(s)); perr == nil && p > 0 && p < 65536 {
				ports = append(ports, p)
			}
		}
	}
	target, portSpec, levelSpec := ctx.Target, "", ""
	if idx := strings.Index(target, "|"); idx >= 0 {
		portSpec = target[idx+1:]
		target = target[:idx]
		if idx2 := strings.Index(portSpec, "|"); idx2 >= 0 {
			levelSpec = portSpec[idx2+1:]
			portSpec = portSpec[:idx2]
		}
	}
	probeLevel := NormalizeProbeLevel(levelSpec)
	if levelSpec == "" {
		probeLevel = NormalizeProbeLevel(e.ProbeLevel)
	}
	// AUD-P2-12：桥接运行上下文（原先 Background 使深度扫描不可取消）+ 进度回调互斥。
	runCtx, runCancel := ctx2BG(ctx)
	defer runCancel()
	var progMu sync.Mutex
	res, err := DiscoverDeep(runCtx, hosts, ports, nil, e.Concurrency,
		DefaultDialTimeout, func(done, total int) {
			progMu.Lock()
			defer progMu.Unlock()
			if ctx.Progress != nil {
				ctx.Progress(done*100/maxInt(total, 1), fmt.Sprintf("%d/%d", done, total))
			}
		}, probeLevel)
	if err != nil {
		return nil, err
	}
	var findings []engines.Finding
	for _, a := range res.Assets {
		findings = append(findings, engines.Finding{
			RuleID: "ASSET-HOST", ItemCode: "2-1-1-001", Verdict: engines.VerdictPartial,
			Summary: fmt.Sprintf("发现主机 %s（%d 个开放服务）", a.IP, len(a.Services)),
		})
	}
	for _, av := range res.ActiveFindings {
		findings = append(findings, engines.Finding{
			RuleID: av.RuleID, Verdict: av.Verdict, SeverityHint: av.Severity,
			Summary: fmt.Sprintf("%s:%d %s", av.Host, av.Port, av.Title),
			Detail:  av.Detail,
		})
	}
	for _, sv := range res.ServiceVersions {
		findings = append(findings, engines.Finding{
			RuleID: "LB-SVC-VERSION", Verdict: engines.VerdictPartial,
			Summary: fmt.Sprintf("%s:%d %s 服务版本 %s（供 NVD 联动复核）", sv.Host, sv.Port, sv.Service, sv.Version),
		})
	}
	if len(res.Assets) == 0 {
		findings = append(findings, engines.Finding{
			RuleID: "ASSET-HOST", ItemCode: "2-1-1-001", Verdict: engines.VerdictNotFound,
			Summary: "目标范围内未发现存活服务",
		})
	}
	return &engines.EngineResult{EngineID: e.Spec().ID, Version: e.Spec().Version, Findings: findings}, nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
