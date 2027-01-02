package depth

// outbound.go —— 数据出境分析（对齐 outbound_engine.py N3，对应 GB/T 45577
// 2-8 数据出境 / 8.1 出境评估 / 10.1 报送）。
//
// 输入：连接/流日志（CSV 或 JSON/JSONL），字段支持常见中文/英文别名；
// 输出：出境连接清单（境内→境外）、按目的地区域/应用聚类、高风险目的标记、
// 未知名与建议（重要数据出境评估/申报）。
//
// 区域归属基于内置 CIDR 种子表 + rules/geoip_cidrs.json 覆盖（离线可替换）；
// 未收录一律标 unknown（正式评估应以客户出口清单/商业 GeoIP 库为准）。

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// geoEntry 区域表条目。
type geoEntry struct {
	cidr   string
	region string
	org    string
	network *net.IPNet
}

// defaultGeoCIDRs 内置最小区域种子（仅常见公共网段示例；对齐 Python DEFAULT_GEO_CIDRS）。
var defaultGeoCIDRs = []geoEntry{
	{cidr: "8.8.8.0/24", region: "US", org: "Google DNS"},
	{cidr: "13.107.0.0/16", region: "US", org: "Microsoft"},
	{cidr: "52.0.0.0/8", region: "US", org: "AWS"},
	{cidr: "104.16.0.0/12", region: "US", org: "Cloudflare"},
	{cidr: "142.250.0.0/15", region: "US", org: "Google"},
	{cidr: "157.240.0.0/16", region: "US", org: "Meta"},
	{cidr: "31.13.64.0/18", region: "US", org: "Meta"},
	{cidr: "203.104.0.0/16", region: "JP", org: "JP sample"},
	{cidr: "13.124.0.0/16", region: "KR", org: "AWS KR"},
	{cidr: "52.74.0.0/16", region: "SG", org: "AWS SG"},
	{cidr: "18.138.0.0/15", region: "SG", org: "AWS SG"},
}

// DOMESTIC_MARKERS / HIGH_RISK_REGIONS（与 Python 一致）。
var domesticMarkers = map[string]bool{"CN": true}
var highRiskRegions = map[string]bool{
	"US": true, "JP": true, "KR": true, "SG": true, "HK": true, "TW": true,
}

// fieldAliases 连接日志字段别名（与 Python FIELD_ALIASES 一致）。
var fieldAliases = map[string][]string{
	"src_ip":     {"src_ip", "源ip", "源地址", "source", "src", "srcaddr"},
	"dst_ip":     {"dst_ip", "目的ip", "目的地址", "destination", "dst", "dstaddr"},
	"port":       {"dst_port", "port", "端口", "dstport"},
	"proto":      {"proto", "protocol", "协议"},
	"bytes":      {"bytes", "流量", "字节数", "size", "bytes_out"},
	"app":        {"app", "application", "应用", "系统"},
	"user":       {"user", "username", "用户"},
	"domain":     {"domain", "host", "hostname", "域名", "sni", "fqdn"},
	"dst_domain": {"dst_domain", "目的域名", "dest_domain"},
}

// connRow 归一化连接行。
type connRow struct {
	SrcIP, DstIP, Port, Proto, Bytes, App, User, Domain, DstDomain string
}

// normRow 字段别名归一（大小写不敏感）。
func normRow(row map[string]any) connRow {
	low := map[string]any{}
	for k, v := range row {
		low[strings.ToLower(strings.TrimSpace(k))] = v
	}
	anyStr := func(v any) string {
		switch t := v.(type) {
		case string:
			return t
		case float64:
			return strconv.FormatFloat(t, 'f', -1, 64)
		case int:
			return strconv.Itoa(t)
		case bool:
			if t {
				return "true"
			}
			return "false"
		}
		return ""
	}
	var out connRow
	for field, aliases := range fieldAliases {
		var val string
		for _, a := range aliases {
			if v, ok := low[a]; ok && v != nil && v != "" {
				val = anyStr(v)
				break
			}
		}
		switch field {
		case "src_ip":
			out.SrcIP = val
		case "dst_ip":
			out.DstIP = val
		case "port":
			out.Port = val
		case "proto":
			out.Proto = val
		case "bytes":
			out.Bytes = val
		case "app":
			out.App = val
		case "user":
			out.User = val
		case "domain":
			out.Domain = val
		case "dst_domain":
			out.DstDomain = val
		}
	}
	return out
}

// loadGeoTable 加载区域表（rules/geoip_cidrs.json 覆盖内置种子）。
func loadGeoTable(rulesDir string) []geoEntry {
	entries := append([]geoEntry{}, defaultGeoCIDRs...)
	if rulesDir != "" {
		raw, err := os.ReadFile(filepath.Join(rulesDir, "geoip_cidrs.json"))
		if err == nil {
			var data map[string]any
			if json.Unmarshal(raw, &data) == nil {
				list := data["entries"]
				if list == nil {
					list = data["cidrs"]
				}
				if arr, ok := list.([]any); ok && len(arr) > 0 {
					entries = entries[:0]
					for _, item := range arr {
						if m, ok := item.(map[string]any); ok {
							cidr, _ := m["cidr"].(string)
							region, _ := m["region"].(string)
							org, _ := m["org"].(string)
							if cidr != "" {
								entries = append(entries, geoEntry{
									cidr: cidr, region: strings.ToUpper(region), org: org,
								})
							}
						}
					}
				}
			}
		}
	}
	var out []geoEntry
	for _, e := range entries {
		if _, ipnet, err := net.ParseCIDR(e.cidr); err == nil && ipnet != nil {
			e.network = ipnet
			out = append(out, e)
		}
	}
	return out
}

// IPClassify 单 IP 归属：私有 → internal；命中种子表 → region；否则 unknown。
type IPClassifyResult struct {
	IP     string `json:"ip"`
	Region string `json:"region"`
	Org    string `json:"org"`
}

// ClassifyIP 归属判定（与 Python classify_ip 口径一致）。
func ClassifyIP(ipStr string, geo []geoEntry) IPClassifyResult {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return IPClassifyResult{IP: ipStr, Region: "invalid"}
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return IPClassifyResult{IP: ipStr, Region: "internal", Org: "私网/内网"}
	}
	for _, e := range geo {
		if e.network.Contains(ip) {
			return IPClassifyResult{IP: ipStr, Region: e.region, Org: e.org}
		}
	}
	return IPClassifyResult{IP: ipStr, Region: "unknown", Org: "未收录（建议导入完整 GeoIP 或出口清单）"}
}

// maxConnLogBytes 连接日志输入上限（AUD-P2：与 fs_guard 深度输入口径一致；
// engines 包不引 services，故本地常量）。
const maxConnLogBytes = 100 << 20

// LoadConnections 读取连接日志（.json/.jsonl/其余按 CSV），字段别名归一。
func LoadConnections(path string) ([]connRow, error) {
	if st, serr := os.Stat(path); serr != nil {
		return nil, serr
	} else if st.Size() > maxConnLogBytes {
		return nil, fmt.Errorf("连接日志文件过大（%d MB，上限 %d MB）", st.Size()>>20, maxConnLogBytes>>20)
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".json", ".jsonl":
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		text := strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff"))
		var objs []map[string]any
		if ext == ".json" && strings.HasPrefix(text, "[") {
			if err := json.Unmarshal([]byte(text), &objs); err != nil {
				return nil, err
			}
		} else {
			for _, line := range strings.Split(text, "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				var obj map[string]any
				if json.Unmarshal([]byte(line), &obj) == nil {
					objs = append(objs, obj)
				}
			}
		}
		rows := make([]connRow, 0, len(objs))
		for _, o := range objs {
			rows = append(rows, normRow(o))
		}
		return rows, nil
	default:
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		rd := csv.NewReader(f)
		records, err := rd.ReadAll()
		if err != nil {
			return nil, err
		}
		if len(records) == 0 {
			return nil, nil
		}
		headers := make([]string, len(records[0]))
		for i, h := range records[0] {
			headers[i] = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "\ufeff")
		}
		rows := make([]connRow, 0, len(records)-1)
		for _, rec := range records[1:] {
			if len(rec) == 0 {
				continue
			}
			obj := map[string]any{}
			for i, v := range rec {
				if i < len(headers) && headers[i] != "" {
					obj[headers[i]] = strings.TrimSpace(v)
				}
			}
			rows = append(rows, normRow(obj))
		}
		return rows, nil
	}
}

// OutboundRow 出境连接条目。
type OutboundRow struct {
	SrcIP    string `json:"src_ip"`
	DstIP    string `json:"dst_ip"`
	Port     string `json:"port"`
	Proto    string `json:"proto"`
	Bytes    string `json:"bytes"`
	App      string `json:"app"`
	User     string `json:"user"`
	Region   string `json:"region"`
	Org      string `json:"org"`
	Domain   string `json:"domain"`
	HighRisk bool   `json:"high_risk"`
}

// RegionStat 区域聚类。
type RegionStat struct {
	Region      string `json:"region"`
	Connections int    `json:"connections"`
	Apps        string `json:"apps"`
}

// OutboundReport 出境分析结果。
type OutboundReport struct {
	TotalAnalyzed int            `json:"total_analyzed"`
	Internal      int            `json:"internal"`
	UnknownCount  int            `json:"unknown_count"`
	Outbound      []OutboundRow  `json:"outbound"`
	ByRegion      []RegionStat   `json:"by_region"`
	ByApp         map[string]int `json:"by_app"`
	Summary       string         `json:"summary"`
}

// AnalyzeOutbound 分析出境连接（与 Python analyze_outbound 口径一致）：
// 内网与境内（CN）跳过；invalid 跳过；unknown 计数保留；出境条目按
// (src, dst, port, region, app) 去重；高风险区域标记 high_risk。
func AnalyzeOutbound(rows []connRow, rulesDir string, domainMap map[string]string) *OutboundReport {
	geo := loadGeoTable(rulesDir)
	rep := &OutboundReport{
		Outbound: []OutboundRow{},
		ByRegion: []RegionStat{},
		ByApp:    map[string]int{},
	}
	seen := map[string]bool{}
	appsByRegion := map[string]map[string]bool{}

	for _, row := range rows {
		rep.TotalAnalyzed++
		dst := strings.TrimSpace(strings.Split(row.DstIP, ":")[0])
		domain := strings.TrimSpace(row.DstDomain)
		if domain == "" {
			domain = strings.TrimSpace(row.Domain)
		}
		if dst == "" && domain != "" && domainMap != nil {
			dst = domainMap[strings.ToLower(domain)]
		}
		if dst == "" {
			continue
		}
		info := ClassifyIP(dst, geo)
		switch info.Region {
		case "internal":
			rep.Internal++
			continue
		case "CN", "invalid":
			continue
		case "unknown":
			rep.UnknownCount++
		}
		key := row.SrcIP + "|" + dst + "|" + row.Port + "|" + info.Region + "|" + row.App
		if seen[key] {
			continue
		}
		seen[key] = true
		rep.Outbound = append(rep.Outbound, OutboundRow{
			SrcIP: row.SrcIP, DstIP: dst, Port: row.Port,
			Proto: strings.ToUpper(row.Proto), Bytes: row.Bytes,
			App: row.App, User: row.User,
			Region: info.Region, Org: info.Org, Domain: domain,
			HighRisk: highRiskRegions[info.Region],
		})
		apps := appsByRegion[info.Region]
		if apps == nil {
			apps = map[string]bool{}
			appsByRegion[info.Region] = apps
		}
		if row.App != "" {
			apps[row.App] = true
			rep.ByApp[row.App]++
		}
	}

	regions := make([]string, 0, len(appsByRegion))
	for r := range appsByRegion {
		regions = append(regions, r)
	}
	sort.Slice(regions, func(i, j int) bool {
		// 按连接数降序（同计数按区域名稳定排序）
		return rep.regionCount(regions[i]) > rep.regionCount(regions[j])
	})
	for _, r := range regions {
		apps := sortedSet(appsByRegion[r])
		if len(apps) > 6 {
			apps = apps[:6]
		}
		rep.ByRegion = append(rep.ByRegion, RegionStat{
			Region: r, Connections: rep.regionCount(r), Apps: strings.Join(apps, "、"),
		})
	}
	rep.Summary = "共分析 " + intStr(rep.TotalAnalyzed) + " 条连接：内网 " +
		intStr(rep.Internal) + " 条；疑似出境 " + intStr(len(rep.Outbound)) +
		" 条（未知归属 " + intStr(rep.UnknownCount) + " 条）"
	return rep
}

func (r *OutboundReport) regionCount(region string) int {
	n := 0
	for _, row := range r.Outbound {
		if row.Region == region {
			n++
		}
	}
	return n
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// IsPublicIPv4 粗判公网地址（pcap 外部目标联动用）。
func IsPublicIPv4(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || ip.To4() == nil {
		return false
	}
	return !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() &&
		!ip.IsUnspecified() && !ip.IsMulticast()
}
