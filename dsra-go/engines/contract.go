// Package engines 定义检测引擎契约与注册表（开发方案 2.2/4.4）。
//
// 设计约束（继承 DSRA 层次 A 既定原则 + 评估报告 5.3 移植规范）：
//   - 引擎零 UI 依赖、可 go test 无头运行；
//   - 自动判定仅为草稿（verdict），须评估员人工复核后方可作为评估依据；
//   - 每条检测规则挂接题库题项 item_code，保证评估依据可溯；
//   - 解析/扫描失败一律降级为 error finding，不向上抛出 GUI 异常。
package engines

import (
	"fmt"
	"sort"
	"sync"
)

// Verdict 判定五态（与 Python tech_check_engine 对齐）
const (
	VerdictPass     = "pass"
	VerdictPartial  = "partial"
	VerdictFail     = "fail"
	VerdictNotFound = "not_found"
	VerdictError    = "error"
)

// Layer 引擎层次
const (
	LayerA = "layer_a" // 离线文件核查（配置基线/账号权限/敏感样本/TLS）
	LayerB = "layer_b" // 主动核查（资产发现/在线敏感检测等，F2）
)

// EngineSpec 引擎契约描述（注册表能力清单来源）
type EngineSpec struct {
	ID           string   // 引擎标识，如 "baseline_mysql"
	Layer        string   // layer_a | layer_b
	Version      string   // 引擎版本
	Capabilities []string // 能力标签，如 ["file_parse", "baseline"]
	RulesDep     []string // 依赖的规则包名（rules/ 目录）
	RequiresAuth bool     // 是否需要授权门禁（主动扫描类为 true）
}

// Finding 单条核查发现（草稿判定，须人工复核）
type Finding struct {
	RuleID       string `json:"rule_id"`
	ItemCode     string `json:"item_code"` // 题库题项，评估依据溯源锚点
	Verdict      string `json:"verdict"`
	SeverityHint string `json:"severity_hint,omitempty"`
	Summary      string `json:"summary,omitempty"`
	Detail       string `json:"detail,omitempty"`
}

// EngineResult 引擎一次运行的输出
type EngineResult struct {
	EngineID string    `json:"engine_id"`
	Version  string    `json:"version"`
	Findings []Finding `json:"findings"`
}

// Engine 检测引擎契约。Run 必须自行降级错误（返回带 VerdictError 的 Finding），
// 仅在无法继续时才返回 error。
type Engine interface {
	Spec() EngineSpec
	Run(ctx RunContext) (*EngineResult, error)
}

// RunContext 引擎运行上下文
type RunContext struct {
	// Target 目标描述（文件路径 / 网段 / 参数，按引擎约定）
	Target string
	// Cancel 取消信号（execution 层注入）
	Cancel <-chan struct{}
	// Progress 进度回调（0-100），可为 nil
	Progress func(percent int, message string)
}

// Registry 引擎注册表（启动期注册，UI 据此渲染能力清单）。
type Registry struct {
	mu      sync.RWMutex
	engines map[string]Engine
}

// NewRegistry 构造空注册表。
func NewRegistry() *Registry {
	return &Registry{engines: make(map[string]Engine)}
}

// Register 注册引擎；ID 冲突返回错误。
func (r *Registry) Register(e Engine) error {
	spec := e.Spec()
	if spec.ID == "" {
		return fmt.Errorf("engine id must not be empty")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.engines[spec.ID]; exists {
		return fmt.Errorf("engine %q already registered", spec.ID)
	}
	r.engines[spec.ID] = e
	return nil
}

// Get 按 ID 取引擎。
func (r *Registry) Get(id string) (Engine, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.engines[id]
	if !ok {
		return nil, fmt.Errorf("engine %q not registered", id)
	}
	return e, nil
}

// List 按 Layer 过滤列出引擎规格（Layer 为空返回全部），按 ID 排序保证稳定。
func (r *Registry) List(layer string) []EngineSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []EngineSpec
	for _, e := range r.engines {
		s := e.Spec()
		if layer == "" || s.Layer == layer {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
