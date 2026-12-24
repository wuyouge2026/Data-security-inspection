package depth

// threat.go —— 威胁检测引擎（对齐 threat_engine.py A：载荷规则 + 窗口行为 + ATT&CK 标注）。
//
//   - 载荷规则 10 类（SQLi/XSS/命令注入/路径遍历/C2/Webshell/反序列化/Log4j/DNS隧道/挖矿），
//     正则与 Python 逐条对齐（同源移植，Go RE2 语法差异处已验证）；
//   - 窗口检测 3 类（端口扫描/DDoS/暴力破解），阈值可由 rules/threat_windows.json 覆盖；
//   - 每条 finding 带 attack_type / mitre_tactic，供 3-3 监测预警条款取证；
//   - 纯标准库（regexp + 滑动窗口），不依赖任何抓包库。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// WindowConfig 窗口行为检测阈值（与 Python DEFAULT_WINDOW_CONFIG 一致）。
type WindowConfig struct {
	WindowSeconds        int `json:"window_seconds"`
	PortScanDistinctPorts int `json:"port_scan_distinct_ports"`
	DDoSEventThreshold   int `json:"ddos_event_threshold"`
	DDoSSourceThreshold  int `json:"ddos_source_threshold"`
	BruteForceThreshold  int `json:"brute_force_threshold"`
}

// DefaultWindowConfig 默认阈值（Python 一致）。
func DefaultWindowConfig() WindowConfig {
	return WindowConfig{
		WindowSeconds: 60, PortScanDistinctPorts: 20,
		DDoSEventThreshold: 100, DDoSSourceThreshold: 10, BruteForceThreshold: 5,
	}
}

// LoadWindowConfig 从 rules/threat_windows.json 加载阈值（缺失/非法键回退默认）。
func LoadWindowConfig(rulesDir string) WindowConfig {
	cfg := DefaultWindowConfig()
	if rulesDir == "" {
		return cfg
	}
	raw, err := os.ReadFile(filepath.Join(rulesDir, "threat_windows.json"))
	if err != nil {
		return cfg
	}
	var data map[string]any
	if json.Unmarshal(raw, &data) != nil {
		return cfg
	}
	applyInt := func(key string, dst *int) {
		if v, ok := data[key].(float64); ok {
			*dst = int(v)
		}
	}
	applyInt("window_seconds", &cfg.WindowSeconds)
	applyInt("port_scan_distinct_ports", &cfg.PortScanDistinctPorts)
	applyInt("ddos_event_threshold", &cfg.DDoSEventThreshold)
	applyInt("ddos_source_threshold", &cfg.DDoSSourceThreshold)
	applyInt("brute_force_threshold", &cfg.BruteForceThreshold)
	return cfg
}

// authPorts 认证类服务端口（暴破检测范围，与 Python AUTH_PORTS 一致）。
var authPorts = map[int]string{
	22: "SSH", 23: "Telnet", 3389: "RDP", 3306: "MySQL",
	5432: "PostgreSQL", 6379: "Redis", 1433: "MSSQL",
	27017: "MongoDB", 1521: "Oracle", 21: "FTP",
}

// failMarkers 认证失败标记（与 Python FAIL_MARKERS 一致）。
var failMarkers = []string{
	"failed password", "access denied", "login failed", "authentication failure",
	"invalid password", "认证失败", "登录失败", "口令错误", "access denied for user",
}

// ThreatFinding 威胁检测 finding（草稿判定，供 service 层转换入库）。
type ThreatFinding struct {
	RuleID       string   `json:"rule_id"`
	ItemCode     string   `json:"item_code"`
	Category     string   `json:"category"`
	Severity     string   `json:"severity"`
	Verdict      string   `json:"verdict"`
	Title        string   `json:"title"`
	Target       string   `json:"target_text,omitempty"`
	Summary      string   `json:"summary"`
	AttackType   string   `json:"attack_type"`
	MITRETactic  string   `json:"mitre_tactic"`
	Samples      []string `json:"samples,omitempty"`
}

// threatRule 载荷规则（id/名称/攻击类型/ATT&CK/严重度/正则组，与 Python PAYLOAD_RULES 同源）。
type threatRule struct {
	id, name, attackType, mitre, severity, itemCode string
	patterns []*regexp.Regexp
}

func mustCompile(patterns ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		if rx, err := regexp.Compile(p); err == nil {
			out = append(out, rx)
		}
	}
	return out
}

// payloadRules 载荷规则表（正则与 Python PAYLOAD_RULES 逐条对齐）。
var payloadRules = []threatRule{
	{id: "IDS-SQLI", name: "SQL 注入", attackType: "SQL注入攻击", mitre: "TA0006", severity: "high", itemCode: "3-3-1-001",
		patterns: mustCompile(
			`(?i)union\s+(?:all\s+)?select`,
			`(?i)'\s*or\s*'?1'?\s*=\s*'?1`,
			`(?i)\bsleep\s*\(\s*\d+\s*\)`,
			`(?i)\bbenchmark\s*\(`,
			`(?i)\bdrop\s+table\b`,
			`(?i)\binformation_schema\.`)},
	{id: "IDS-XSS", name: "XSS 注入", attackType: "XSS攻击", mitre: "TA0006", severity: "medium", itemCode: "3-3-1-001",
		patterns: mustCompile(
			`(?i)<script[^>]*>`,
			`(?i)onerror\s*=`,
			`(?i)javascript:`,
			`(?i)<img[^>]+src\s*=\s*['\"]?javascript:`,
			`(?i)document\.cookie`)},
	{id: "IDS-CMDI", name: "命令注入", attackType: "命令注入", mitre: "TA0002", severity: "high", itemCode: "3-3-1-001",
		patterns: mustCompile(
			`(?i)(?:;|\||&&|\|\|)\s*(?:id|whoami|uname\s+-a|cat\s+/etc/passwd)\b`,
			`(?i)(?:;|\|)\s*(?:wget|curl)\s+https?://`,
			`(?i)(?:;|\|)\s*(?:bash|sh|powershell)\s+-[ci]`,
			`(?i)/bin/(?:ba|z)?sh\s+-[ci]`)},
	{id: "IDS-TRAVERSAL", name: "路径遍历", attackType: "路径遍历", mitre: "TA0004", severity: "high", itemCode: "3-3-1-001",
		patterns: mustCompile(
			`(?:\.\./){2,}`,
			`(?:\.\.\\){2,}`,
			`(?i)/etc/passwd\b`,
			`(?i)\bwin\.ini\b`,
			`(?i)%2e%2e%2f`)},
	{id: "IDS-C2", name: "疑似 C2/后门通信", attackType: "C2通信", mitre: "TA0011", severity: "medium", itemCode: "3-3-1-001",
		patterns: mustCompile(
			`(?i)/(?:gate|beacon|panel|bot|task)\.(?:php|jsp|aspx?)\b`,
			`(?i)User-Agent:\s*(?:curl|wget|python-requests)/[\d.]+`,
			`(?i)\bcmd=(?:whoami|systeminfo|ipconfig)\b`)},
	{id: "IDS-WEBSHELL", name: "Webshell 特征", attackType: "Webshell上传", mitre: "TA0002", severity: "high", itemCode: "3-3-1-001",
		patterns: mustCompile(
			`(?i)eval\s*\(\s*\$_(?:POST|GET|REQUEST)`,
			`(?i)assert\s*\(\s*\$_(?:POST|GET)`,
			`(?i)Runtime\.getRuntime\s*\(\s*\)\.exec`,
			`(?i)ProcessBuilder\s*\(`,
			`(?i)\bcmd\.exe\s*/c\b`)},
	{id: "IDS-DESER", name: "反序列化攻击", attackType: "反序列化攻击", mitre: "TA0002", severity: "high", itemCode: "3-3-1-001",
		patterns: mustCompile(
			`(?i)java\.io\.ObjectInputStream`,
			`(?i)readObject\s*\(`,
			`(?i)CommonsCollections\d?`,
			`(?i)ysoserial`,
			`\xac\xed\x00\x05`)},
	{id: "IDS-LOG4J", name: "Log4j 攻击", attackType: "Log4j攻击", mitre: "TA0002", severity: "critical", itemCode: "3-3-1-001",
		patterns: mustCompile(
			`(?i)\$\{jndi:(?:ldap|rmi|dns|http)s?://`,
			`(?i)\$\{[^}]{0,40}jndi`)},
	{id: "IDS-DNSTUNNEL", name: "DNS 隧道", attackType: "DNS隧道", mitre: "TA0011", severity: "medium", itemCode: "3-3-1-001",
		patterns: mustCompile(
			`(?i)(?:[a-z2-7]{30,}\.){2,}[a-z]{2,}`,
			`(?i)\b[a-f0-9]{40,}\.(?:com|net|org|cn)\b`)},
	{id: "IDS-MINER", name: "挖矿木马", attackType: "挖矿木马", mitre: "TA0040", severity: "high", itemCode: "3-3-1-001",
		patterns: mustCompile(
			`(?i)stratum\+(?:tcp|ssl)://`,
			`(?i)\bxmrig\b`,
			`(?i)\bminerd\b`,
			`(?i)coinhive`,
			`(?i)nicehash`,
			`(?i)moneroocean`)},
}

func threatFinding(ruleID, name, attackType, mitre, severity, itemCode,
	target, summary string, samples []string) ThreatFinding {
	if itemCode == "" {
		itemCode = "3-3-1-001"
	}
	return ThreatFinding{
		RuleID: ruleID, Category: "威胁检测", ItemCode: itemCode,
		Severity: severity, Verdict: "partial",
		Title: "检测到" + name + "特征", Target: target,
		Summary: summary + "（ATT&CK " + mitre + "）",
		AttackType: attackType, MITRETactic: mitre, Samples: samples,
	}
}

// ScanPayload 对文本载荷做规则匹配（同规则只报一次，与 Python scan_payload 一致）。
func ScanPayload(text string, excludeIDs map[string]bool) []ThreatFinding {
	if text == "" {
		return nil
	}
	var findings []ThreatFinding
	for _, rule := range payloadRules {
		if excludeIDs[rule.id] {
			continue
		}
		for _, rx := range rule.patterns {
			if loc := rx.FindStringIndex(text); loc != nil {
				frag := text[loc[0]:loc[1]]
				if len(frag) > 40 {
					frag = frag[:40]
				}
				sampleStart := loc[0] - 20
				if sampleStart < 0 {
					sampleStart = 0
				}
				sampleEnd := loc[0] + 60
				if sampleEnd > len(text) {
					sampleEnd = len(text)
				}
				findings = append(findings, threatFinding(
					rule.id, rule.name, rule.attackType, rule.mitre, rule.severity,
					rule.itemCode, "",
					"载荷命中规则「"+rule.name+"」（片段 '"+frag+"'）",
					[]string{text[sampleStart:sampleEnd]}))
				break
			}
		}
	}
	return findings
}

// ---------------------------------------------------------------------------
// 窗口行为检测
// ---------------------------------------------------------------------------

// NormalizedEvent 归一化事件（字段别名兼容见 NormalizeEvents）。
type NormalizedEvent struct {
	Ts      float64 `json:"ts"`
	SrcIP   string  `json:"src_ip"`
	DstIP   string  `json:"dst_ip"`
	DstPort int     `json:"dst_port"`
	Proto   string  `json:"proto"`
	Payload string  `json:"payload"`
	Status  string  `json:"status"`
}

var eventFieldAliases = map[string][]string{
	"ts":      {"ts", "timestamp", "time"},
	"src_ip":  {"src_ip", "src", "source"},
	"dst_ip":  {"dst_ip", "dst", "destination"},
	"dst_port": {"dst_port", "dport", "port"},
	"proto":   {"proto", "protocol"},
	"payload": {"payload", "payload_text", "text"},
	"status":  {"status"},
}

func parseTs(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case int:
		return float64(t)
	case string:
		for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
			if tt, err := time.Parse(layout, t); err == nil {
				return float64(tt.Unix())
			}
		}
	}
	return 0
}

// NormalizeEvents 事件字段别名归一（JSON 对象数组输入；与 Python normalize_events 对齐）。
func NormalizeEvents(events []map[string]any) []NormalizedEvent {
	out := make([]NormalizedEvent, 0, len(events))
	for _, e := range events {
		ev := NormalizedEvent{}
		for field, aliases := range eventFieldAliases {
			var val any
			for _, a := range aliases {
				if v, ok := e[a]; ok && v != nil && v != "" {
					val = v
					break
				}
			}
			switch field {
			case "ts":
				ev.Ts = parseTs(val)
			case "dst_port":
				switch t := val.(type) {
				case float64:
					ev.DstPort = int(t)
				case string:
					ev.DstPort, _ = strconv.Atoi(t)
				}
			case "proto":
				if s, ok := val.(string); ok {
					ev.Proto = strings.ToUpper(s)
				}
			default:
				if s, ok := val.(string); ok {
					switch field {
					case "src_ip":
						ev.SrcIP = s
					case "dst_ip":
						ev.DstIP = s
					case "payload":
						ev.Payload = s
					case "status":
						ev.Status = s
					}
				}
			}
		}
		out = append(out, ev)
	}
	return out
}

// ScanWindows 窗口行为检测：端口扫描 / DDoS / 暴力破解（与 Python scan_windows 口径一致）。
func ScanWindows(events []NormalizedEvent, cfg WindowConfig) []ThreatFinding {
	if len(events) == 0 {
		return nil
	}
	sorted := make([]NormalizedEvent, len(events))
	copy(sorted, events)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Ts < sorted[j].Ts })
	window := float64(cfg.WindowSeconds)

	var findings []ThreatFinding

	// 1) 端口扫描：单源窗口内不同目的端口数超阈值
	portsBySrc := map[string][]NormalizedEvent{}
	for _, e := range sorted {
		portsBySrc[e.SrcIP] = append(portsBySrc[e.SrcIP], e)
	}
	srcs := sortedKeys(portsBySrc)
	for _, src := range srcs {
		items := portsBySrc[src]
		portSet := map[int]bool{}
		var tsList []float64
		for _, e := range items {
			if e.DstPort != 0 {
				portSet[e.DstPort] = true
			}
			if e.Ts != 0 {
				tsList = append(tsList, e.Ts)
			}
		}
		if len(portSet) < cfg.PortScanDistinctPorts {
			continue
		}
		span := 0.0
		if len(tsList) >= 2 {
			span = tsList[len(tsList)-1] - tsList[0]
		}
		if span > window*10 {
			continue
		}
		findings = append(findings, threatFinding(
			"IDS-WIN-PORTSCAN", "端口扫描行为", "端口扫描", "TA0043", "medium", "3-3-1-001",
			src,
			intStr(int(span))+"s 内访问 "+intStr(len(portSet))+" 个不同端口（阈值 "+
				intStr(cfg.PortScanDistinctPorts)+"）", nil))
	}

	// 2) DDoS：单目的窗口内事件数/源数超阈值
	eventsByDst := map[string][]NormalizedEvent{}
	for _, e := range sorted {
		eventsByDst[e.DstIP] = append(eventsByDst[e.DstIP], e)
	}
	dsts := sortedKeys(eventsByDst)
	for _, dst := range dsts {
		items := eventsByDst[dst]
		if len(items) < cfg.DDoSEventThreshold {
			continue
		}
		srcSet := map[string]bool{}
		for _, e := range items {
			srcSet[e.SrcIP] = true
		}
		if len(srcSet) < cfg.DDoSSourceThreshold {
			continue
		}
		findings = append(findings, threatFinding(
			"IDS-WIN-DDOS", "DDoS/流量洪泛", "DDoS", "TA0040", "high", "3-3-1-001",
			dst,
			intStr(cfg.WindowSeconds)+"s 窗口内收到 "+intStr(len(items))+" 个事件、"+
				intStr(len(srcSet))+" 个来源（阈值 "+intStr(cfg.DDoSEventThreshold)+"/"+
				intStr(cfg.DDoSSourceThreshold)+"）", nil))
	}

	// 3) 暴力破解：认证端口高频失败
	type bruteKey struct{ src, dst string; port int }
	brute := map[bruteKey]int{}
	for _, e := range sorted {
		if authPorts[e.DstPort] == "" {
			continue
		}
		text := strings.ToLower(e.Payload)
		marker := e.Status == "401" || e.Status == "403"
		if !marker {
			for _, m := range failMarkers {
				if strings.Contains(text, m) {
					marker = true
					break
				}
			}
		}
		if marker {
			brute[bruteKey{e.SrcIP, e.DstIP, e.DstPort}]++
		}
	}
	for k, count := range brute {
		if count < cfg.BruteForceThreshold {
			continue
		}
		findings = append(findings, threatFinding(
			"IDS-WIN-BRUTE", "暴力破解", "暴力破解", "TA0006", "high", "3-3-1-001",
			k.src+" → "+k.dst+":"+intStr(k.port)+"("+authPorts[k.port]+")",
			"认证失败 "+intStr(count)+" 次（阈值 "+intStr(cfg.BruteForceThreshold)+"）", nil))
	}
	return findings
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func intStr(n int) string { return strconv.Itoa(n) }
