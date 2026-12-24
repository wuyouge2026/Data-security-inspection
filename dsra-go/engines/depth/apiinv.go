// Package depth 深度工具链引擎（对齐 Python 工具箱移植批次）：
//
//	apiinv.go    接口资产画像（对齐 api_inventory.py：路径归一化/风险标签/分级）
//	threat.go    威胁检测（对齐 threat_engine.py：载荷规则 + 窗口行为 + ATT&CK 标注）
//	outbound.go  数据出境分析（对齐 outbound_engine.py：GeoIP 归属/出境清单/聚类）
//	pcap.go      pcap/pcapng 离线解析（对齐 pcap_engine.py：TCP 流重组 + 多维检测）
//
// 共同约束（继承工具箱红线）：
//   - 零 UI/存储依赖，纯数据进出，可 go test 无头运行；
//   - 自动判定仅为草稿（verdict），须人工复核后方可作为评估依据；
//   - 规则外置（rules/ 目录），支持离线替换更新；
//   - 解析失败降级为 error finding，不向调用方抛出中断。
package depth

import (
	"regexp"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// 接口资产画像（对齐 api_inventory.py）
// ---------------------------------------------------------------------------

var (
	uuidRe = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	hexRe  = regexp.MustCompile(`(?i)/(?:[0-9a-f]{16,})(/|$)`)
	numRe  = regexp.MustCompile(`/\d+(/|$)`)
	slashRe = regexp.MustCompile(`/{2,}`)
)

// 敏感参数提示词 / 写方法 / 文件与跳转提示（与 Python 常量一致）。
var sensitiveParamHints = []string{
	"id", "uid", "user", "account", "phone", "mobile", "email", "card",
	"token", "key", "secret", "password", "pwd", "file", "path", "url",
	"callback", "redirect", "next", "sql", "cmd", "query",
}
var writeMethods = map[string]bool{"POST": true, "PUT": true, "PATCH": true, "DELETE": true}
var highScoreMethods = map[string]bool{"DELETE": true}
var fileParamHints = []string{"file", "path", "filename", "upload", "download", "dir"}
var redirectHints = []string{"callback", "redirect", "next", "url", "return"}

// NormalizePath 路径归一化：去查询/锚点、UUID/十六进制/数字段替换 {id}、压缩斜杠。
func NormalizePath(uri string) string {
	path := uri
	if idx := strings.Index(path, "?"); idx >= 0 {
		path = path[:idx]
	}
	if idx := strings.Index(path, "#"); idx >= 0 {
		path = path[:idx]
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return "/"
	}
	path = uuidRe.ReplaceAllString(path, "/{id}")
	path = hexRe.ReplaceAllString(path, "/{id}$1")
	path = numRe.ReplaceAllString(path, "/{id}$1")
	path = slashRe.ReplaceAllString(path, "/")
	if len(path) > 1 {
		path = strings.TrimRight(path, "/")
	}
	if path == "" {
		return "/"
	}
	return path
}

// QueryKeys 提取查询参数键（小写）。
func QueryKeys(uri string) []string {
	q := ""
	if idx := strings.Index(uri, "?"); idx >= 0 {
		q = uri[idx+1:]
	}
	if q == "" {
		return nil
	}
	var keys []string
	for _, pair := range strings.Split(q, "&") {
		if pair == "" {
			continue
		}
		key := pair
		if eq := strings.Index(pair, "="); eq >= 0 {
			key = pair[:eq]
		}
		key = strings.TrimSpace(key)
		if key != "" {
			keys = append(keys, strings.ToLower(key))
		}
	}
	return keys
}

func anyHint(hints []string, text string) bool {
	for _, h := range hints {
		if strings.Contains(text, h) {
			return true
		}
	}
	return false
}

// RiskTags 风险标签（口径与 Python risk_tags 一致）。
func RiskTags(method, path string, keys []string, unauth bool) []string {
	var tags []string
	keyJoin := strings.Join(keys, "")
	if unauth {
		tags = append(tags, "疑似未鉴权")
	}
	lowerPath := strings.ToLower(path)
	if anyHint(sensitiveParamHints, keyJoin) ||
		anyHint([]string{"/user", "/account", "/member", "/customer"}, lowerPath) {
		tags = append(tags, "敏感数据参数")
	}
	if writeMethods[method] {
		tags = append(tags, "写操作")
	}
	if highScoreMethods[method] {
		tags = append(tags, "高危方法")
	}
	if strings.Contains(path, "{id}") {
		tags = append(tags, "疑似越权(IDOR)")
	}
	if anyHint(fileParamHints, keyJoin) || strings.Contains(lowerPath, "file") {
		tags = append(tags, "文件操作")
	}
	if anyHint(redirectHints, keyJoin) {
		tags = append(tags, "跳转/回调")
	}
	return tags
}

// RiskLevel 风险分级（打分口径与 Python risk_level 一致）。
func RiskLevel(tags []string, method string) string {
	score := 0
	tagSet := map[string]bool{}
	for _, t := range tags {
		tagSet[t] = true
	}
	if tagSet["疑似未鉴权"] {
		score += 5
	}
	if tagSet["写操作"] {
		score += 2
	}
	if tagSet["高危方法"] {
		score += 2
	}
	if tagSet["敏感数据参数"] {
		score += 2
	}
	if tagSet["疑似越权(IDOR)"] {
		score += 2
	}
	if tagSet["文件操作"] {
		score += 1
	}
	if tagSet["跳转/回调"] {
		score += 1
	}
	if score >= 6 {
		return "high"
	}
	if score >= 3 {
		return "medium"
	}
	return "low"
}

// APIEndpoint 结构化接口画像条目。
type APIEndpoint struct {
	Endpoint       string   `json:"endpoint"`
	Method         string   `json:"method"`
	URI            string   `json:"uri"`
	NormalizedPath string   `json:"normalized_path"`
	QueryKeys      []string `json:"query_keys"`
	RiskTags       []string `json:"risk_tags"`
	RiskLevel      string   `json:"risk_level"`
}

// EnrichEndpoints 把 "GET /api/x?id=1" 列表转为结构化接口画像（同 (method, path) 去重）。
func EnrichEndpoints(endpoints []string, unauth bool) []APIEndpoint {
	seen := map[[2]string]bool{}
	out := []APIEndpoint{}
	for _, ep := range endpoints {
		raw := strings.TrimSpace(ep)
		if raw == "" {
			continue
		}
		method, uri := "GET", raw
		if idx := strings.Index(raw, " "); idx >= 0 {
			method = strings.ToUpper(strings.TrimSpace(raw[:idx]))
			uri = strings.TrimSpace(raw[idx+1:])
		}
		norm := NormalizePath(uri)
		key := [2]string{method, norm}
		if seen[key] {
			continue
		}
		seen[key] = true
		keys := QueryKeys(uri)
		tags := RiskTags(method, norm, keys, unauth)
		out = append(out, APIEndpoint{
			Endpoint: raw, Method: method, URI: uri,
			NormalizedPath: norm, QueryKeys: keys,
			RiskTags: tags, RiskLevel: RiskLevel(tags, method),
		})
	}
	return out
}

// APIInventory 单主机接口台账（含风险分级统计）。
type APIInventory struct {
	Host     string         `json:"host"`
	Total    int            `json:"total"`
	Counts   map[string]int `json:"counts"`
	HighRisk []APIEndpoint  `json:"high_risk"`
	Entries  []APIEndpoint  `json:"entries"`
}

// BuildInventory 按探测结果生成接口台账（按风险降序排列）。
func BuildInventory(host string, endpoints []string, unauthSample bool) *APIInventory {
	entries := EnrichEndpoints(endpoints, unauthSample)
	inv := &APIInventory{
		Host: host, Total: len(entries),
		Counts: map[string]int{"high": 0, "medium": 0, "low": 0},
		HighRisk: []APIEndpoint{}, Entries: entries,
	}
	for _, e := range entries {
		inv.Counts[e.RiskLevel]++
	}
	sort.SliceStable(entries, func(i, j int) bool {
		// 按风险分值降序：high > medium > low
		ri, rj := rankOf(entries[i].RiskLevel), rankOf(entries[j].RiskLevel)
		if ri != rj {
			return ri > rj
		}
		return entries[i].NormalizedPath < entries[j].NormalizedPath
	})
	for _, e := range entries {
		if e.RiskLevel == "high" {
			inv.HighRisk = append(inv.HighRisk, e)
		}
	}
	return inv
}

func rankOf(level string) int {
	switch level {
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}
