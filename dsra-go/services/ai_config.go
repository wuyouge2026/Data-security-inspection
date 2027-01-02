package services

// ai_config.go —— AI 增强模块配置（4.17.9 用户需求：左侧导航"AI 增强"聚合
// NLP/AI 模型配置）。配置持久化到 data/ai_config.json：
//
//	{
//	  "nlp_model_dir": "…",        // 空 = 默认探测（exe 旁 chinese-roberta-wwm-ext）
//	  "nlp_smart_enabled": true,   // 风险智能评定（NLP+规则融合）开关
//	  "updated_at": "…"
//	}
//
// 保存后即时重置 NLP sidecar 客户端（下次智能评定按新配置懒加载）。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"dsra-go/engines/layera"
	"dsra-go/engines/llm"
)

// AIConfig AI 模型配置（data/ai_config.json）。
type AIConfig struct {
	NLPModelDir     string `json:"nlp_model_dir"`       // 空 = 默认探测
	NLPSmartEnabled bool   `json:"nlp_smart_enabled"`   // 风险智能评定开关
	LLMAPIBase      string `json:"llm_api_base"`        // 空 = 本地 Ollama 默认
	LLMModel        string `json:"llm_model"`           // 空 = qwen2.5:7b
	LLMAPIKey       string `json:"llm_api_key"`         // 云端模式用；本地留空
	LLMEnabled      bool   `json:"llm_enabled"`         // LLM 生成类能力开关（默认关闭）
	LLMTimeoutSec   int    `json:"llm_timeout_seconds"` // 对话超时秒数（0/缺省 = 90）
	UpdatedAt       string `json:"updated_at,omitempty"`
}

// LLMEffectiveTimeout 对话超时秒数（<=0 回填默认 90；夹取 10-600）。
func (c AIConfig) LLMEffectiveTimeout() int {
	t := c.LLMTimeoutSec
	if t <= 0 {
		t = 90
	}
	if t < 10 {
		t = 10
	}
	if t > 600 {
		t = 600
	}
	return t
}

// LLMEffectiveConfig LLM 实际生效连接参数（空值回填默认：本地 Ollama）。
func (c AIConfig) LLMEffectiveConfig() (apiBase, model, apiKey string) {
	apiBase = c.LLMAPIBase
	if strings.TrimSpace(apiBase) == "" {
		apiBase = "http://localhost:11434/v1"
	}
	model = c.LLMModel
	if strings.TrimSpace(model) == "" {
		model = "qwen2.5:7b"
	}
	return apiBase, model, c.LLMAPIKey
}

// LLMEffectiveFull 全部生效参数（apiBase, model, apiKey, timeoutSec）。
func (c AIConfig) LLMEffectiveFull() (string, string, string, int) {
	a, m, k := c.LLMEffectiveConfig()
	return a, m, k, c.LLMEffectiveTimeout()
}

const aiConfigFile = "ai_config.json"

var aiConfigMu sync.Mutex

// aiConfigPath data 目录下的配置文件（cwd 已由 main.go anchorDataDir 锚定）。
func aiConfigPath() string { return filepath.Join("data", aiConfigFile) }

// LoadAIConfig 读取配置（无文件/解析失败返回默认值）。
func LoadAIConfig() AIConfig {
	aiConfigMu.Lock()
	defer aiConfigMu.Unlock()
	cfg := AIConfig{NLPSmartEnabled: true} // 默认开启
	data, err := os.ReadFile(aiConfigPath())
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(data, &cfg) // 部分字段缺失保持默认
	return cfg
}

// SaveAIConfig 写配置（写审计；返回最终生效配置）。
// GetAIConfig 返回的 llm_api_key 为掩码 "***"；前端原样回传时在此保留原值，
// 避免脱敏回写覆盖真实 key（配套 P2 修复）。
func (s *RiskService) SaveAIConfig(userID int64, cfg AIConfig, ip string) (AIConfig, error) {
	// AUD-P0-1：掩码解析必须在加锁前完成（LoadAIConfig 内部加同一把非重入锁，
	// 锁内调用会确定性自死锁）。
	if cfg.LLMAPIKey == "***" {
		cfg.LLMAPIKey = LoadAIConfig().LLMAPIKey
	}
	aiConfigMu.Lock()
	defer aiConfigMu.Unlock()
	if cfg.NLPModelDir != "" {
		if st, err := os.Stat(cfg.NLPModelDir); err != nil || !st.IsDir() {
			return cfg, fmt.Errorf("模型目录不存在: %s", cfg.NLPModelDir)
		}
	}
	cfg.UpdatedAt = time.Now().Format("2006-01-02 15:04:05")
	if strings.TrimSpace(cfg.LLMAPIBase) != "" &&
		!strings.HasPrefix(cfg.LLMAPIBase, "http://") && !strings.HasPrefix(cfg.LLMAPIBase, "https://") {
		// AUD-P3：精确前缀校验（原 HasPrefix("http") 会放过 httpx:// 等畸形值）
		return cfg, fmt.Errorf("LLM API 地址须以 http(s):// 开头")
	}
	if cfg.LLMTimeoutSec < 0 || cfg.LLMTimeoutSec > 600 {
		return cfg, fmt.Errorf("对话超时须在 0（默认）或 10-600 秒之间")
	}
	if err := os.MkdirAll("data", 0o755); err != nil {
		return cfg, err
	}
	data, _ := json.MarshalIndent(cfg, "", "  ")
	// 0600：文件含 llm_api_key（审计修复 #8），与证据文件权限口径一致
	if err := os.WriteFile(aiConfigPath(), data, 0o600); err != nil {
		return cfg, err
	}
	s.ResetAI() // 配置变更 → 重置 NLP/LLM sidecar（下次按新配置懒加载）
	s.audit.Log(userID, "保存", "AI 增强",
		fmt.Sprintf("AI 模型配置更新：NLP目录=%q、智能评定=%v、LLM=%v（%s/%s，超时%d秒）",
			cfg.NLPModelDir, cfg.NLPSmartEnabled, cfg.LLMEnabled, cfg.LLMEffectiveAPIBase(), cfg.LLMEffectiveModel(), cfg.LLMEffectiveTimeout()),
		"成功", ip)
	return cfg, nil
}

// ResetAI 重置 NLP + LLM 客户端（配置变更后生效；进程内已加载的 sidecar 关闭）。
func (s *RiskService) ResetAI() {
	s.nlpMu.Lock()
	defer s.nlpMu.Unlock()
	if s.nlp != nil {
		s.nlp.Close()
	}
	s.nlp = nil
	s.nlpOnce = false
	if s.llm != nil {
		s.llm.Close()
	}
	s.llm = nil
	s.llmOnce = false
}

// ResetNLP 旧名兼容（内部转 ResetAI）。
func (s *RiskService) ResetNLP() { s.ResetAI() }

// NLPModelDirFor 智能评定实际使用的模型目录（配置 > 默认探测）。
func NLPModelDirFor(cfg AIConfig) string {
	if cfg.NLPModelDir != "" {
		return cfg.NLPModelDir
	}
	return layera.NLPDefaultModelDir()
}

// LLMEffectiveAPIBase / LLMEffectiveModel 模板便捷取值（审计文案用）。
func (c AIConfig) LLMEffectiveAPIBase() string { a, _, _ := c.LLMEffectiveConfig(); return a }
func (c AIConfig) LLMEffectiveModel() string   { _, m, _ := c.LLMEffectiveConfig(); return m }

// ensureLLM 懒加载 LLM 客户端（配置开关关闭 → nil 降级；测试 SKIP_REAL 同样跳过）。
func (s *RiskService) ensureLLM() *llm.LLMClient {
	s.nlpMu.Lock()
	defer s.nlpMu.Unlock()
	if s.llmOnce {
		return s.llm
	}
	s.llmOnce = true
	if strings.EqualFold(os.Getenv("DSRA_LLM_SKIP_REAL"), "1") ||
		strings.EqualFold(os.Getenv("DSRA_NLP_SKIP_REAL"), "1") {
		return nil
	}
	cfg := LoadAIConfig()
	if !cfg.LLMEnabled {
		return nil // 用户未启用 LLM → 生成类能力全降级
	}
	apiBase, model, apiKey, timeoutSec := cfg.LLMEffectiveFull()
	c, err := llm.NewLLMClient(apiBase, model, apiKey, timeoutSec)
	if err != nil {
		s.audit.Log(0, "AI 增强", "LLM", "LLM sidecar 启动失败，降级为模板/规则模式："+err.Error(), "降级", "")
		return nil
	}
	s.llm = c
	return s.llm
}
