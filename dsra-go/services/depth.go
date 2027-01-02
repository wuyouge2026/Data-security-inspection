package services

// depth.go —— 深度工具链编排服务（engines/depth 四件套）：
//	threat_detect   威胁检测（事件流文件：JSON/JSONL/CSV）
//	outbound_check  数据出境分析（连接日志文件：CSV/JSON/JSONL）
//	api_inventory   接口资产画像（接口清单文件：每行 "GET /path"）
//	pcap_analyze    pcap/pcapng 离线解析（原始抓包文件）
//
// 结果统一持久化为证据草批（复用 F1 复核链路：evidence_imports + evidence_findings），
// 全量结构化结果写入导入 payload 供前端展示；所有判定均为草稿，须人工复核。

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"dsra-go/engines"
	"dsra-go/engines/depth"
	"dsra-go/engines/layera"
	"dsra-go/repositories"
)

// DepthService 深度工具链服务。
type DepthService struct {
	audit        *AuditService
	evidenceRepo *repositories.EvidenceImportRepo
	projects     *repositories.ProjectRepo
	policy       *PolicyService
	rulesDirFn   func() string
}

// SetPolicy 注入策略模板（执行期统一应用：威胁排除/侵入性钳制）。
func (s *DepthService) SetPolicy(p *PolicyService) { s.policy = p }

// SetRulesDirFn 注入规则目录解析函数。
func (s *DepthService) SetRulesDirFn(fn func() string) { s.rulesDirFn = fn }

func (s *DepthService) rulesDir() string {
	if s.rulesDirFn != nil {
		return s.rulesDirFn()
	}
	if v := os.Getenv("DSRA_RULES_DIR"); v != "" {
		return v
	}
	return "rules"
}

// threatExcludes 策略威胁规则排除集合（无策略时 nil）。
func (s *DepthService) threatExcludes() map[string]bool {
	if s.policy == nil {
		return nil
	}
	return s.policy.Get().ExcludeSet()
}

// DepthEngineSpec 引擎描述（前端能力清单）。
type DepthEngineSpec struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Input       string `json:"input"`
	RequiresAuth bool  `json:"requires_auth"`
}

// ListEngines 深度引擎能力清单。
func (s *DepthService) ListEngines() []DepthEngineSpec {
	return []DepthEngineSpec{
		{ID: "threat_detect", Name: "威胁检测（载荷规则+窗口行为+ATT&CK）",
			Input: "事件流文件 .json/.jsonl/.csv（ts/src_ip/dst_ip/dst_port/payload…）", RequiresAuth: false},
		{ID: "outbound_check", Name: "数据出境分析（GeoIP 归属/聚类/高风险标记）",
			Input: "连接日志 .csv/.json/.jsonl（src_ip/dst_ip/port/app…）", RequiresAuth: false},
		{ID: "api_inventory", Name: "接口资产画像（归一化/风险标签/分级）",
			Input: "接口清单文件（每行 \"GET /api/path\"）", RequiresAuth: false},
		{ID: "pcap_analyze", Name: "pcap/pcapng 离线解析（流重组+HTTP/敏感/TLS 检测）",
			Input: "pcap/pcapng 抓包文件", RequiresAuth: false},
	}
}

// depthRunResult 单引擎运行产物。
type depthRunResult struct {
	summary  string
	findings []repositories.FindingRow
	payload  any
}

// Run 执行深度引擎并持久化（返回 evidence_import_id 与 findings 数）。
func (s *DepthService) Run(userID, projectID int64, engineID, filePath, ip string) (int64, int, error) {
	if _, err := s.projects.GetByID(projectID); err != nil {
		return 0, 0, fmt.Errorf("项目不存在: %w", err)
	}
	var result *depthRunResult
	var err error
	switch engineID {
	case "threat_detect":
		result, err = s.runThreat(filePath)
	case "outbound_check":
		result, err = s.runOutbound(filePath)
	case "api_inventory":
		result, err = s.runAPIInventory(filePath)
	case "pcap_analyze":
		result, err = s.runPcap(filePath)
	case "tls_cert_scan":
		// AUD 决策⑧：接线证书/TLS 引擎（先修：输入限额 + TLV 溢出钳制已落位）。
		result, err = s.runTLSCert(filePath)
	default:
		return 0, 0, fmt.Errorf("未知深度引擎：%s", engineID)
	}
	if err != nil {
		s.audit.Log(userID, "深度核查", engineID,
			fmt.Sprintf("项目 %d 执行失败（文件 %s）：%v", projectID, filepath.Base(filePath), err),
			"失败", ip)
		return 0, 0, err
	}

	payloadJSON, _ := json.Marshal(result.payload)
	importID, ierr := s.evidenceRepo.CreateImport(projectID,
		"深度核查 "+engineID, "1.0", "DSRA-Go", ServiceVersion,
		time.Now().Format(time.RFC3339), string(payloadJSON), "", userID)
	if ierr != nil {
		return 0, 0, ierr
	}
	for i := range result.findings {
		result.findings[i].ImportID = importID
		result.findings[i].ProjectID = projectID
		if _, ierr := s.evidenceRepo.InsertFinding(&result.findings[i]); ierr != nil {
			return importID, 0, ierr
		}
	}
	s.audit.Log(userID, "深度核查", engineID,
		fmt.Sprintf("项目 %d 完成（文件 %s）：%s，草稿 finding %d 条待复核",
			projectID, filepath.Base(filePath), result.summary, len(result.findings)),
		"成功", ip)
	return importID, len(result.findings), nil
}

// runTLSCert 证书/TLS 引擎接入深度工具链（AUD 决策⑧）：
// RunCheckTLS 结果映射为草稿 findings（自动判定仅为草稿，须复核——INV-2）。
func (s *DepthService) runTLSCert(path string) (*depthRunResult, error) {
	// AUD 决策⑧：与其他深度引擎一致，入口先限流（20MB 与 layera 口径一致）。
	if err := errIfFileTooLarge(path, 20<<20, "TLS/证书文件"); err != nil {
		return nil, err
	}
	res := layera.RunCheckTLS(path, time.Now())
	if res.FileError != "" {
		return nil, fmt.Errorf("TLS/证书核查失败：%s", res.FileError)
	}
	summary := "TLS/证书核查完成"
	findings := make([]repositories.FindingRow, 0, len(res.Findings))
	for _, f := range res.Findings {
		verdict := f.Verdict
		switch verdict {
		case engines.VerdictPass:
			verdict = "pass"
		case engines.VerdictPartial:
			verdict = "partial"
		case engines.VerdictFail:
			verdict = "fail"
		default:
			verdict = "error"
		}
		findings = append(findings, repositories.FindingRow{
			RuleID: f.RuleID, Category: "encryption_tls", ItemCode: f.ItemCode,
			Verdict: verdict, SummaryText: f.RuleName + "：" + f.Detail,
			DetailText: f.Advice,
			TargetJSON: fmt.Sprintf(`{"file":%q}`, res.FileName),
		})
	}
	if res.FileError != "" {
		summary += "（文件错误：" + res.FileError + "）"
	}
	return &depthRunResult{summary: summary, findings: findings, payload: res}, nil
}

// loadThreatEvents 事件流文件加载（JSON 数组 / JSONL / CSV）。
func loadThreatEvents(path string) ([]map[string]any, error) {
	return loadLooseRecords(path)
}

// loadLooseRecords 通用松散记录加载（JSON 数组 / JSONL / CSV → map 列表）。
func loadLooseRecords(path string) ([]map[string]any, error) {
	if err := errIfFileTooLarge(path, MaxDepthInputBytes, "输入文件"); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := strings.TrimPrefix(string(raw), "\ufeff")
	trimmed := strings.TrimSpace(text)
	var objs []map[string]any
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &objs); err == nil {
			return objs, nil
		}
	}
	// JSONL
	isJSONL := true
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "{") {
			isJSONL = false
			break
		}
	}
	if isJSONL {
		for _, line := range strings.Split(trimmed, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var obj map[string]any
			if json.Unmarshal([]byte(line), &obj) != nil {
				return nil, fmt.Errorf("JSONL 行解析失败")
			}
			objs = append(objs, obj)
		}
		if len(objs) > 0 {
			return objs, nil
		}
	}
	// CSV
	if strings.EqualFold(filepath.Ext(path), ".csv") {
		return parseCSVRecords(text)
	}
	return nil, fmt.Errorf("无法识别的事件文件格式（支持 JSON 数组 / JSONL / CSV）")
}

// runThreat 威胁检测执行。
func (s *DepthService) runThreat(path string) (*depthRunResult, error) {
	rows, err := loadThreatEvents(path)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("事件文件为空")
	}
	cfg := depth.LoadWindowConfig(s.rulesDir())
	excludes := s.threatExcludes()
	events := depth.NormalizeEvents(rows)
	findings := depth.ScanWindows(events, cfg)
	payloadHits := 0
	for _, ev := range events {
		if ev.Payload == "" {
			continue
		}
		for _, f := range depth.ScanPayload(ev.Payload, excludes) {
			if f.Target == "" {
				f.Target = ev.SrcIP + " → " + ev.DstIP + ":" + intStr(ev.DstPort)
			}
			findings = append(findings, f)
		}
	}
	out := depthRunResult{payload: map[string]any{
		"engine": "threat_detect", "events": len(rows),
		"window_config": cfg, "findings": findings,
	}}
	for _, f := range findings {
		out.findings = append(out.findings, repositories.FindingRow{
			RuleID: f.RuleID, Category: "threat_detect", ItemCode: f.ItemCode,
			Verdict: f.Verdict, SummaryText: f.Title + "：" + f.Summary,
			TargetJSON: marshalTarget(map[string]any{
				"target": f.Target, "attack_type": f.AttackType,
				"mitre_tactic": f.MITRETactic, "severity": f.Severity,
			}),
		})
		payloadHits++
	}
	out.summary = fmt.Sprintf("事件 %d 条，威胁 finding %d 条", len(rows), payloadHits)
	return &out, nil
}

// runOutbound 出境分析执行。
func (s *DepthService) runOutbound(path string) (*depthRunResult, error) {
	rows, err := depth.LoadConnections(path)
	if err != nil {
		return nil, err
	}
	rep := depth.AnalyzeOutbound(rows, s.rulesDir(), nil)
	out := depthRunResult{payload: map[string]any{
		"engine": "outbound_check", "report": rep,
	}}
	for _, r := range rep.Outbound {
		ruleID := "OB-FOREIGN-REGION"
		verdict := "partial"
		if r.HighRisk {
			ruleID = "OB-HIGH-RISK-REGION"
		}
		if r.Region == "unknown" {
			ruleID = "OB-UNKNOWN-REGION"
			verdict = "error" // 无法归属：需人工补录出口清单
		}
		out.findings = append(out.findings, repositories.FindingRow{
			RuleID: ruleID, Category: "outbound_transfer", ItemCode: "",
			Verdict: verdict,
			SummaryText: fmt.Sprintf("%s → %s:%s (%s) %s%s",
				r.SrcIP, r.DstIP, r.Port, r.Region, r.App,
				map[bool]string{true: "【高风险区域】", false: ""}[r.HighRisk]),
			TargetJSON: marshalTarget(map[string]any{
				"dst_ip": r.DstIP, "region": r.Region, "org": r.Org,
				"app": r.App, "domain": r.Domain, "high_risk": r.HighRisk,
			}),
		})
	}
	out.summary = rep.Summary
	return &out, nil
}

// runAPIInventory 接口画像执行。
func (s *DepthService) runAPIInventory(path string) (*depthRunResult, error) {
	if err := errIfFileTooLarge(path, MaxDepthInputBytes, "接口画像输入"); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var endpoints []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			endpoints = append(endpoints, line)
		}
	}
	if len(endpoints) == 0 {
		return nil, fmt.Errorf("接口清单为空")
	}
	inv := depth.BuildInventory(filepath.Base(path), endpoints, false)
	out := depthRunResult{payload: map[string]any{
		"engine": "api_inventory", "inventory": inv,
	}}
	for _, e := range inv.Entries {
		verdict := "partial"
		if e.RiskLevel == "high" {
			verdict = "fail" // 高风险接口：草稿定级失败，须复核
		}
		out.findings = append(out.findings, repositories.FindingRow{
			RuleID: "API-" + strings.ToUpper(e.RiskLevel), Category: "api_inventory",
			ItemCode: "", Verdict: verdict,
			SummaryText: fmt.Sprintf("%s %s [%s] %s",
				e.Method, e.NormalizedPath, e.RiskLevel, strings.Join(e.RiskTags, "、")),
			TargetJSON: marshalTarget(map[string]any{
				"method": e.Method, "uri": e.URI, "tags": e.RiskTags,
			}),
		})
	}
	out.summary = fmt.Sprintf("接口 %d 个（高 %d / 中 %d / 低 %d）",
		inv.Total, inv.Counts["high"], inv.Counts["medium"], inv.Counts["low"])
	return &out, nil
}

// runPcap pcap 解析执行。
func (s *DepthService) runPcap(path string) (*depthRunResult, error) {
	rep, err := depth.ParsePcapFile(path, s.rulesDir())
	if err != nil {
		return nil, err
	}
	// 策略应用：威胁规则排除（命中但被排除的规则从草稿剔除）
	excludes := s.threatExcludes()
	if len(excludes) > 0 {
		filtered := rep.Findings[:0]
		for _, f := range rep.Findings {
			if !excludes[f.RuleID] {
				filtered = append(filtered, f)
			}
		}
		rep.Findings = filtered
	}
	out := depthRunResult{payload: map[string]any{
		"engine": "pcap_analyze", "report": rep,
	}}
	for _, f := range rep.Findings {
		out.findings = append(out.findings, repositories.FindingRow{
			RuleID: f.RuleID, Category: "threat_detect", ItemCode: f.ItemCode,
			Verdict: f.Verdict, SummaryText: f.Title + "：" + f.Summary,
			TargetJSON: marshalTarget(map[string]any{
				"target": f.Target, "attack_type": f.AttackType,
				"mitre_tactic": f.MITRETactic, "source": "pcap",
			}),
		})
	}
	for _, h := range rep.Sensitive {
		out.findings = append(out.findings, repositories.FindingRow{
			RuleID: h.PatternID, Category: "sensitive_storage", ItemCode: "3-4-1-003",
			Verdict: "partial",
			SummaryText: fmt.Sprintf("pcap 载荷命中敏感规则 %s %d 处", h.PatternID, h.Count),
			TargetJSON:  marshalTarget(map[string]any{"source": "pcap"}),
		})
	}
	out.summary = fmt.Sprintf("报文 %d / TCP 流 %d / HTTP %d / TLS 记录 %d / 外部目标 %d",
		rep.Packets, rep.TCPFlows, len(rep.HTTPRequests), rep.TLSRecords, len(rep.ExternalTargets))
	return &out, nil
}

// parseCSVRecords CSV 文本 → map 列表（首行表头）。
func parseCSVRecords(text string) ([]map[string]any, error) {
	rd := csv.NewReader(strings.NewReader(text))
	records, err := rd.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("CSV 解析失败: %w", err)
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("CSV 为空")
	}
	headers := make([]string, len(records[0]))
	for i, h := range records[0] {
		headers[i] = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "\ufeff")
	}
	out := make([]map[string]any, 0, len(records)-1)
	for _, rec := range records[1:] {
		if len(rec) == 0 {
			continue
		}
		obj := map[string]any{}
		for i, v := range rec {
			if i < len(headers) && headers[i] != "" && strings.TrimSpace(v) != "" {
				obj[headers[i]] = strings.TrimSpace(v)
			}
		}
		if len(obj) > 0 {
			out = append(out, obj)
		}
	}
	return out, nil
}

// marshalTarget 目标信息 JSON（空 map → 空串）。
func marshalTarget(m map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return string(b)
}

// intStr 局部 helper（避免依赖 depth 内部符号）。
func intStr(n int) string { return fmt.Sprintf("%d", n) }

