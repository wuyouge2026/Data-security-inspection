package aiassist

// llm_plugin.go —— WP10 AC-026：本地 LLM 插件桩（默认禁用、端点可配）。
// system_config.ai_llm_endpoint 为空 → available()=false，主流程不受任何影响（INV-1/CON-2）。

import "fmt"

// LLMConfig LLM 插件配置（来自 system_config.ai_llm_endpoint）。
type LLMConfig struct {
	Endpoint string `json:"ai_llm_endpoint"` // 空 = 禁用
	Enabled  bool   `json:"ai_llm_enabled"`
}

// LLMPlugin 本地 LLM 插件桩。
type LLMPlugin struct {
	cfg LLMConfig
}

// NewLLMPlugin 构造（endpoint 空 = 禁用）。
func NewLLMPlugin(cfg LLMConfig) *LLMPlugin { return &LLMPlugin{cfg: cfg} }

// Available 是否可用（默认禁用口径：endpoint 为空或未启用）。
func (p *LLMPlugin) Available() bool {
	return p.cfg.Enabled && p.cfg.Endpoint != ""
}

// Complete LLM 调用桩（默认禁用：返回明确错误，主流程不受影响）。
func (p *LLMPlugin) Complete(prompt string) (string, error) {
	if !p.Available() {
		return "", fmt.Errorf("LLM 插件未启用（默认禁用；可在系统配置设置端点）")
	}
	// 插件槽位：接入外部 LLM 端点为后续版本扩展（当前返回禁用错误）
	return "", fmt.Errorf("LLM 端点未配置完整（当前版本仅提供插件槽位）")
}
