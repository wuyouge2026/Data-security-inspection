package services

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dsra-go/engines/layera"
	"dsra-go/engines/layerb"
	"dsra-go/execution"
	"dsra-go/repositories"
)

// ServiceVersion 与 exe 版本一致（证据 producer 字段使用）。
const ServiceVersion = "2.0.0-dev"

// LayerBScanService 层次 B 主动核查编排服务（F2）：
// 授权门禁 → 白名单抑制 → 并发发现 → 结果持久化（复用证据导入链路，逐条人工复核）。
type LayerBScanService struct {
	orch          *execution.Orchestrator
	whitelist     *WhitelistService
	policy        *PolicyService
	evidenceRepo  *repositories.EvidenceImportRepo
	projects      *repositories.ProjectRepo
	audit         *AuditService
	dbPath        string
	rulesDirFn    func() string
	mu            sync.Mutex
	emitter       func(event string, payload any)
}

// SetOrchestrator 注入编排器（App 启动时创建）。
func (s *LayerBScanService) SetOrchestrator(o *execution.Orchestrator) { s.orch = o }

// SetPolicy 注入策略模板（侵入性上限钳制）。
func (s *LayerBScanService) SetPolicy(p *PolicyService) { s.policy = p }

// SetDBPath 注入数据库路径。
func (s *LayerBScanService) SetDBPath(p string) { s.dbPath = p }

// SetRulesDirFn 注入规则目录解析函数。
func (s *LayerBScanService) SetRulesDirFn(fn func() string) { s.rulesDirFn = fn }

// SetEmitter 注入前端事件发射器（Wails EventsEmit）。
func (s *LayerBScanService) SetEmitter(fn func(event string, payload any)) {
	s.mu.Lock()
	s.emitter = fn
	s.mu.Unlock()
}

func (s *LayerBScanService) emit(event string, payload any) {
	s.mu.Lock()
	fn := s.emitter
	s.mu.Unlock()
	if fn != nil {
		fn(event, payload)
	}
}

func (s *LayerBScanService) rulesDir() string {
	if s.rulesDirFn != nil {
		return s.rulesDirFn()
	}
	if v := os.Getenv("DSRA_RULES_DIR"); v != "" {
		return v
	}
	return "rules"
}

// ScanProgress 扫描进度事件。
type ScanProgress struct {
	TaskID  string `json:"task_id"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Message string `json:"message,omitempty"`
}

// ScanDone 扫描完成事件。
type ScanDone struct {
	TaskID          string             `json:"task_id"`
	Assets          []layerb.DiscoveredAsset `json:"assets"`
	EvidenceImportID int64             `json:"evidence_import_id"`
	FindingsCount   int                `json:"findings_count"`
	HostsScanned    int                `json:"hosts_scanned"`
	Suppressed      int                `json:"suppressed"`
	DurationMS      int64              `json:"duration_ms"`
}

// ScanFailed 扫描失败事件。
type ScanFailed struct {
	TaskID string `json:"task_id"`
	Error  string `json:"error"`
}

// StartScan 发起层次 B 主动核查：
// 授权门禁（scopeRef 必填，凭证写入审计）→ 白名单抑制 → 有界并发深度发现（D1~D6，
// probeLevel 控制侵入性：passive/standard/deep）→ banner 敏感检测（规则单源）→
// 主动探测 findings（Redis 未授权/TLS 证书）持久化为证据草批（复用 F1 复核链路）。
func (s *LayerBScanService) StartScan(userID int64, projectID int64, targets, scopeRef string,
	ports []int, ip, probeLevel string) (string, error) {
	probeLevel = layerb.NormalizeProbeLevel(probeLevel)
	if s.policy != nil { // 策略模板：侵入性上限钳制（对齐 Python policy_engine）
		probeLevel = s.policy.Get().CapProbeLevel(probeLevel)
	}

	if strings.TrimSpace(scopeRef) == "" {
		s.audit.Log(userID, "授权确认", "层次B核查",
			fmt.Sprintf("项目 %d 发起扫描被拒绝：授权凭证缺失", projectID), "失败：未授权", ip)
		return "", fmt.Errorf("未提供授权范围凭证（scope_ref）：主动核查必须在书面授权范围内执行")
	}
	if _, err := s.projects.GetByID(projectID); err != nil {
		return "", fmt.Errorf("项目不存在: %w", err)
	}
	hosts, err := layerb.ParseTargets(targets)
	if err != nil {
		s.audit.Log(userID, "授权确认", "层次B核查",
			fmt.Sprintf("项目 %d 扫描目标解析失败：%v", projectID, err), "失败", ip)
		return "", err
	}
	if len(hosts) == 0 {
		return "", fmt.Errorf("未解析出有效目标")
	}
	if s.orch == nil {
		return "", fmt.Errorf("任务编排器未初始化")
	}
	matcher, err := s.whitelist.BuildMatcher(projectID)
	if err != nil {
		return "", err
	}
	taskID := fmt.Sprintf("layerb-%d", time.Now().UnixNano())

	// 授权门禁记录（凭证入审计，评估依据可溯）
	s.audit.Log(userID, "授权确认", "层次B核查",
		fmt.Sprintf("项目 %d 发起主动核查：任务 %s，目标 %d 主机，授权范围：%s",
			projectID, taskID, len(hosts), scopeRef), "已确认", ip)

	rulesDir := s.rulesDir()
	uid := userID
	svc := s

	err = s.orch.Submit(taskID, func(ctx context.Context, progress func(int, string)) error {
		// AUD-P2：进度回调来自并发 worker，去重计数用原子操作（-race 干净）。
		var lastPct atomic.Int32
		lastPct.Store(-1)
		res, derr := layerb.DiscoverDeep(ctx, hosts, ports, matcher, layerb.DefaultConcurrency,
			layerb.DefaultDialTimeout, func(done, total int) {
				pct := int32(done * 100 / maxInt2(total, 1))
				if old := lastPct.Swap(pct); old != pct {
					progress(int(pct), fmt.Sprintf("端口探测 %d/%d", done, total))
				}
			}, probeLevel)
		if derr != nil {
			return derr
		}
		// banner 敏感检测（规则单源：与层次 A 一致）
		var findings []repositories.FindingRow
		for _, a := range res.Assets {
			findings = append(findings, repositories.FindingRow{
				ImportID: 0, ProjectID: projectID, RuleID: "ASSET-HOST",
				Category: "asset", ItemCode: "2-1-1-001", Verdict: "partial",
				SummaryText: fmt.Sprintf("发现主机 %s（%d 个开放服务）", a.IP, len(a.Services)),
				TargetJSON:  fmt.Sprintf(`{"host":%q}`, a.IP),
			})
			for _, sv := range a.Services {
				if sv.Banner != "" {
					for _, h := range layera.ScanSensitiveText(sv.Banner, rulesDir) {
						findings = append(findings, repositories.FindingRow{
							ImportID: 0, ProjectID: projectID, RuleID: h.PatternID,
							Category: "sensitive_storage", ItemCode: "3-4-1-003",
							Verdict: "partial",
							SummaryText: fmt.Sprintf("%s:%d banner 命中 %d 处",
								a.IP, sv.Port, h.Count),
							TargetJSON: fmt.Sprintf(`{"host":%q,"port":%d}`, a.IP, sv.Port),
						})
					}
				}
				if sv.Version != "" {
					findings = append(findings, repositories.FindingRow{
						ImportID: 0, ProjectID: projectID, RuleID: "LB-SVC-VERSION",
						Category: "config_baseline", ItemCode: "",
						Verdict: "partial",
						SummaryText: fmt.Sprintf("%s:%d %s 服务版本 %s（供 NVD 联动复核）",
							a.IP, sv.Port, sv.Type, sv.Version),
						TargetJSON: fmt.Sprintf(`{"host":%q,"port":%d,"service":%q,"version":%q}`,
							a.IP, sv.Port, sv.Type, sv.Version),
					})
				}
			}
		}
		// D3/D5 主动探测 findings（草稿，转人工复核）
		for _, af := range res.ActiveFindings {
			category := "config_baseline"
			if af.RuleID == "LB-REDIS-UNAUTH" {
				category = "weak_password"
			}
			findings = append(findings, repositories.FindingRow{
				ImportID: 0, ProjectID: projectID, RuleID: af.RuleID,
				Category: category, ItemCode: af.ItemCode, Verdict: af.Verdict,
				SummaryText: fmt.Sprintf("%s:%d %s", af.Host, af.Port, af.Title),
				TargetJSON: fmt.Sprintf(`{"host":%q,"port":%d,"severity":%q}`,
					af.Host, af.Port, af.Severity),
			})
		}
		// 持久化：证据草批（复用 F1 复核链路）
		assetsJSON, _ := json.Marshal(res.Assets)
		importID, ierr := svc.evidenceRepo.CreateImport(projectID,
			"层次B主动核查 "+taskID, "1.0", "DSRA-Go", ServiceVersion,
			time.Now().Format(time.RFC3339), string(assetsJSON), "", uid)
		if ierr != nil {
			return ierr
		}
		for i := range findings {
			findings[i].ImportID = importID
			if _, ierr := svc.evidenceRepo.InsertFinding(&findings[i]); ierr != nil {
				return ierr
			}
		}
		svc.whitelist.CommitHits(matcher)

		done := ScanDone{
			TaskID: taskID, Assets: res.Assets, EvidenceImportID: importID,
			FindingsCount: len(findings), HostsScanned: res.HostsScanned,
			Suppressed: res.Suppressed, DurationMS: res.DurationMS,
		}
		svc.audit.Log(uid, "扫描完成", "层次B核查",
			fmt.Sprintf("任务 %s 完成：主机 %d（抑制 %d），资产 %d，finding %d（草稿待复核），耗时 %dms",
				taskID, res.HostsScanned, res.Suppressed, len(res.Assets), len(findings), res.DurationMS),
			"成功", ip)
		svc.emit("layerb:done", done)
		return nil
	}, func(e execution.Event) {
		switch e.State {
		case execution.TaskRunning:
			s.emit("layerb:progress", ScanProgress{TaskID: e.TaskID, Done: 0, Message: e.Message})
		case execution.TaskFailed:
			s.emit("layerb:failed", ScanFailed{TaskID: e.TaskID, Error: e.Error})
			s.audit.Log(uid, "扫描失败", "层次B核查",
				fmt.Sprintf("任务 %s 失败：%s", e.TaskID, e.Error), "失败", ip)
		case execution.TaskCanceled:
			s.audit.Log(uid, "扫描取消", "层次B核查",
				fmt.Sprintf("任务 %s 被取消", e.TaskID), "已取消", ip)
		}
	})
	return taskID, err
}

// CancelScan 取消扫描任务。
func (s *LayerBScanService) CancelScan(taskID string) bool {
	if s.orch == nil {
		return false
	}
	return s.orch.Cancel(taskID)
}

// ListRules 白名单规则列表（当前项目 + 全局）。
func (s *LayerBScanService) ListRules(projectID int64) ([]repositories.WhitelistRule, error) {
	return s.whitelist.ListRules(projectID)
}

// AddRule 新增白名单规则（写审计）。
func (s *LayerBScanService) AddRule(userID int64, ruleType, pattern, note, ip string) (int64, error) {
	return s.whitelist.AddRule(userID, ruleType, pattern, note, "", "", ip)
}

// DeleteRule 删除白名单规则（写审计）。
func (s *LayerBScanService) DeleteRule(userID int64, id, projectID int64, ip string) error {
	return s.whitelist.DeleteRule(userID, id, projectID, ip)
}

func maxInt2(a, b int) int {
	if a > b {
		return a
	}
	return b
}


