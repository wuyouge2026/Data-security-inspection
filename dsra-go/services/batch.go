package services

// batch.go —— 批量任务单编排（对齐 Python tool_orchestrator batch）：
//	任务单 JSON（tool_task 格式：{name, authorization, operator, concurrency, tasks:[...]}）
//	→ 深度引擎并发执行（检测并发、入库经单连接 SQLite 天然串行）
//	→ 每任务结果入证据草批 → 汇总 manifest（含各任务 import_id/findings/错误）。
//
// 与 Python 差异口径：Python 工具链（db-scan/api/backup 等）在 Go 版未全部移植，
// 任务单中未知 tool 不中断批次，逐条记为 skipped（交付清单可见）。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"dsra-go/engines/depth"
)

// BatchService 批量编排服务。
type BatchService struct {
	depth  *DepthService
	policy *PolicyService
	audit  *AuditService
}

// BatchTask 单任务定义（兼容 tool_task 格式字段名）。
type BatchTask struct {
	Tool     string `json:"tool"`                // 引擎 ID 或 Python 工具别名
	File     string `json:"file"`                // 目标文件（Go 深度引擎统一文件输入）
	Dir      string `json:"dir,omitempty"`       // 目录输入（pcap 批量：取首个匹配文件集）
	Log      string `json:"log,omitempty"`       // Python outbound 字段别名
	ProbeLevel string `json:"level,omitempty"`   // Python layerb/api 字段别名
}

// BatchManifest 批量任务单。
type BatchManifest struct {
	Name         string     `json:"name"`
	Authorization string    `json:"authorization"`
	Operator     string     `json:"operator"`
	Concurrency  int        `json:"concurrency"`
	Tasks        []BatchTask `json:"tasks"`
}

// BatchTaskResult 单任务结果。
type BatchTaskResult struct {
	Index    int    `json:"index"`
	Tool     string `json:"tool"`
	Status   string `json:"status"` // done | skipped | failed
	ImportID int64  `json:"evidence_import_id,omitempty"`
	Findings int    `json:"findings,omitempty"`
	Error    string `json:"error,omitempty"`
}

// BatchReport 批量执行报告（manifest）。
type BatchReport struct {
	Name          string            `json:"name"`
	Authorization string            `json:"authorization,omitempty"`
	StartedAt     string            `json:"started_at"`
	DurationMS    int64             `json:"duration_ms"`
	Concurrency   int               `json:"concurrency"`
	Results       []BatchTaskResult `json:"results"`
	Done          int               `json:"done"`
	Skipped       int               `json:"skipped"`
	Failed        int               `json:"failed"`
}

// pythonToolAlias Python 工具名 → Go 深度引擎映射（未列出的为 skipped）。
var pythonToolAlias = map[string]string{
	"outbound":   "outbound_check",
	"api":        "api_inventory",
	"pcap":       "pcap_analyze",
	"threat":     "threat_detect",
	"outbound_check": "outbound_check",
	"api_inventory":  "api_inventory",
	"pcap_analyze":   "pcap_analyze",
	"threat_detect":  "threat_detect",
}

// resolveFile 任务文件解析（file > log > dir 目录内首个 pcap/日志文件）。
func (b *BatchService) resolveFile(t BatchTask) (string, error) {
	candidates := []string{t.File, t.Log}
	for _, c := range candidates {
		if c != "" {
			if _, err := os.Stat(c); err != nil {
				return "", fmt.Errorf("文件不存在：%s", c)
			}
			return c, nil
		}
	}
	if t.Dir != "" {
		entries, err := os.ReadDir(t.Dir)
		if err != nil {
			return "", fmt.Errorf("目录不可读：%s", t.Dir)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() {
				continue
			}
			ext := filepath.Ext(name)
			if t.Tool == "pcap" || t.Tool == "pcap_analyze" {
				if ext == ".pcap" || ext == ".pcapng" || ext == ".cap" {
					return filepath.Join(t.Dir, name), nil
				}
			}
		}
		return "", fmt.Errorf("目录内无可解析文件：%s", t.Dir)
	}
	return "", fmt.Errorf("任务缺少 file/log/dir 输入")
}

// RunTaskFile 执行批量任务单（写审计；返回汇总 manifest）。
func (b *BatchService) RunTaskFile(userID, projectID int64, taskPath, ip string) (*BatchReport, error) {
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		return nil, fmt.Errorf("读取任务单失败: %w", err)
	}
	var manifest BatchManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("任务单 JSON 解析失败: %w", err)
	}
	if len(manifest.Tasks) == 0 {
		return nil, fmt.Errorf("任务单不含任务（tasks 为空）")
	}
	concurrency := manifest.Concurrency
	if concurrency <= 0 {
		concurrency = 2
	}
	if concurrency > 8 {
		concurrency = 8 // 单机保护上限
	}

	// 授权门禁：任务单 authorization 为空则拒绝（主动类引擎红线）
	if manifest.Authorization == "" {
		b.audit.Log(userID, "授权确认", "批量编排",
			fmt.Sprintf("项目 %d 批量任务单被拒绝：authorization 缺失", projectID), "失败：未授权", ip)
		return nil, fmt.Errorf("任务单缺少 authorization（主动核查须书面授权凭证）")
	}

	policy := b.policy.Get()
	report := &BatchReport{
		Name: manifest.Name, Authorization: manifest.Authorization,
		StartedAt: time.Now().Format(time.RFC3339), Concurrency: concurrency,
		Results: make([]BatchTaskResult, len(manifest.Tasks)),
	}
	start := time.Now()

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, task := range manifest.Tasks {
		wg.Add(1)
		go func(idx int, t BatchTask) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			engineID, ok := pythonToolAlias[t.Tool]
			if !ok {
				report.Results[idx] = BatchTaskResult{Index: idx, Tool: t.Tool,
					Status: "skipped", Error: "Go 版未移植该工具（批次不中断）"}
				return
			}
			filePath, ferr := b.resolveFile(t)
			if ferr != nil {
				report.Results[idx] = BatchTaskResult{Index: idx, Tool: t.Tool,
					Status: "failed", Error: ferr.Error()}
				return
			}
			importID, count, rerr := b.depth.Run(userID, projectID, engineID, filePath, ip)
			if rerr != nil {
				report.Results[idx] = BatchTaskResult{Index: idx, Tool: t.Tool,
					Status: "failed", Error: rerr.Error()}
				return
			}
			report.Results[idx] = BatchTaskResult{Index: idx, Tool: t.Tool,
				Status: "done", ImportID: importID, Findings: count}
		}(i, task)
	}
	wg.Wait()

	// 侵入性上限策略对层次B类后续调用生效提示（depth.Run 内部经 LayerB 路径不受此控制，此处仅策略落盘校验）
	_ = policy.CapProbeLevel("deep")

	for _, r := range report.Results {
		switch r.Status {
		case "done":
			report.Done++
		case "skipped":
			report.Skipped++
		case "failed":
			report.Failed++
		}
	}
	report.DurationMS = time.Since(start).Milliseconds()

	b.audit.Log(userID, "批量编排", "工具核查",
		fmt.Sprintf("项目 %d 批量任务单 %q 执行完成：%d/%d 成功（跳过 %d、失败 %d），授权 %s",
			projectID, manifest.Name, report.Done, len(manifest.Tasks),
			report.Skipped, report.Failed, manifest.Authorization),
		map[bool]string{true: "成功", false: "部分失败"}[report.Failed == 0], ip)
	return report, nil
}

var _ = depth.DefaultWindowConfig // 保留 depth 引用（清单可见性）
