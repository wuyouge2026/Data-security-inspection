package services

// ai_config_test.go —— AI 增强配置持久化 + 智能评定开关链路验证。

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"dsra-go/models"
	"dsra-go/engines/llm"
)

// AUD-P0-1：掩码 "***" 回传不得触发 aiConfigMu 重入死锁。
func TestSaveAIConfigMaskedKeyDoesNotDeadlock(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	done := make(chan AIConfig, 1)
	go func() {
		cfg, err := svc.Risks.SaveAIConfig(admin.ID, AIConfig{
			NLPSmartEnabled: true,
			LLMAPIBase:      "https://api.example.com/v1",
			LLMEnabled:      true,
			LLMTimeoutSec:   30,
			LLMAPIKey:       "***", // GetAIConfig 掩码回传形态
		}, "")
		if err != nil {
			t.Errorf("SaveAIConfig: %v", err)
		}
		done <- cfg
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("SaveAIConfig 掩码回传死锁（AUD-P0-1）")
	}
}

func TestAIConfigRoundtripAndSwitch(t *testing.T) {
	t.Setenv("DSRA_NLP_SKIP_REAL", "1")
	t.Setenv("DSRA_LLM_SKIP_REAL", "1")
	// 编译期引用 llm 包（客户端构造器签名回归）
	var _ *llm.LLMClient = nil
	// 测试 cwd 隔离：改写到临时目录（t.TempDir 会切走 data 相对路径——
	// 直接在当前 cwd 的 data/ 下写，测完清理）
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "AI 配置验证项目")

	// 1) 默认配置（无文件）→ 智能评定开启
	if cfg := LoadAIConfig(); !cfg.NLPSmartEnabled {
		t.Fatalf("默认 NLPSmartEnabled = false (want true)")
	}

	// 2) 保存配置（关闭开关）
	if _, err := svc.Risks.SaveAIConfig(admin.ID, AIConfig{NLPSmartEnabled: false}, ""); err != nil {
		t.Fatalf("save config: %v", err)
	}
	if _, err := os.Stat(filepath.Join("data", "ai_config.json")); err != nil {
		t.Fatalf("config file missing: %v", err)
	}
	if cfg := LoadAIConfig(); cfg.NLPSmartEnabled {
		t.Fatalf("roundtrip: NLPSmartEnabled = true (want false)")
	}

	// 3) 开关关闭 → 智能评定仍可用但全规则模式（NLP 层禁用）
	id, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全管理",
		RiskCategory: "开关测试", RiskDescription: "存在数据安全制度缺失或不完善风险",
	}, "")
	if err != nil {
		t.Fatalf("identify: %v", err)
	}
	outs, err := svc.Risks.AnalyzeBatchSmart(admin.ID, []int64{id}, "")
	if err != nil {
		t.Fatalf("smart: %v", err)
	}
	if outs[0].Method != "rules" {
		t.Fatalf("method = %s (开关关闭应为 rules)", outs[0].Method)
	}

	// 4) 恢复开启 + 无效模型目录报错
	if _, err := svc.Risks.SaveAIConfig(admin.ID, AIConfig{NLPSmartEnabled: true}, ""); err != nil {
		t.Fatalf("save enable: %v", err)
	}
	if _, err := svc.Risks.SaveAIConfig(admin.ID, AIConfig{NLPModelDir: filepath.Join("data", "no-such-dir"), NLPSmartEnabled: true}, ""); err == nil {
		t.Fatal("无效模型目录应报错")
	}

	// 5) LLM 配置：默认关闭、无效 api_base 报错、有效配置回填默认值 + 超时夹取
	if cfg := LoadAIConfig(); cfg.LLMEnabled {
		t.Fatalf("默认 LLMEnabled = true (want false)")
	}
	if _, err := svc.Risks.SaveAIConfig(admin.ID, AIConfig{LLMAPIBase: "ftp://x", LLMEnabled: true}, ""); err == nil {
		t.Fatal("非法 api_base 应报错")
	}
	if _, err := svc.Risks.SaveAIConfig(admin.ID, AIConfig{LLMEnabled: true, LLMTimeoutSec: 700}, ""); err == nil {
		t.Fatal("超时 700 应报错")
	}
	if _, err := svc.Risks.SaveAIConfig(admin.ID, AIConfig{LLMEnabled: true, LLMTimeoutSec: 300}, ""); err != nil {
		t.Fatalf("save llm: %v", err)
	}
	cfg := LoadAIConfig()
	apiBase, model, _ := cfg.LLMEffectiveConfig()
	if apiBase != "http://localhost:11434/v1" || model != "qwen2.5:7b" {
		t.Fatalf("LLM 默认回填 = %s / %s", apiBase, model)
	}
	if cfg.LLMEffectiveTimeout() != 300 {
		t.Fatalf("超时回读 = %d (want 300)", cfg.LLMEffectiveTimeout())
	}
	if _, err := svc.Risks.SaveAIConfig(admin.ID, AIConfig{LLMEnabled: true, LLMTimeoutSec: 0}, ""); err != nil {
		t.Fatalf("save default timeout: %v", err)
	}
	if got := LoadAIConfig().LLMEffectiveTimeout(); got != 90 {
		t.Fatalf("默认超时 = %d (want 90)", got)
	}

	// 清理测试配置文件（避免污染开发库）
	_ = os.Remove(filepath.Join("data", "ai_config.json"))
}
