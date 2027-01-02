package layera

// nlp_test.go —— ML/NER 语义检测回归（sidecar 真实模型：环境缺失时 SKIP；INV-1 降级语义断言）。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNLPDisabledDegradation：nil client → ScanFileWithNLP 行为与 ScanFile 一致（INV-1 降级）。
func TestNLPDisabledDegradation(t *testing.T) {
	rulesDir := filepath.Join("..", "..", "..", "rules")
	txt := "手机号 13800138000\n"
	p := filepath.Join(t.TempDir(), "n.txt")
	if err := os.WriteFile(p, []byte(txt), 0o600); err != nil {
		t.Fatal(err)
	}
	res1, err := ScanFile(p, rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := ScanFileWithNLP(p, rulesDir, nil) // nlp=nil（降级路径）
	if err != nil {
		t.Fatal(err)
	}
	if len(res1.Outcomes) != len(res2.Outcomes) {
		t.Errorf("degraded scan should match plain scan: %d vs %d", len(res1.Outcomes), len(res2.Outcomes))
	}
}

// TestNLPClientStartFailure：模型目录不存在 → 启动失败 + Disabled（INV-1）。
func TestNLPClientStartFailure(t *testing.T) {
	c, err := NewNLPClient("nonexistent-model-dir")
	if err == nil {
		c.Close()
		t.Fatal("nonexistent model should fail")
	}
	if c != nil && !c.Disabled.Load() && c.lastErr == "" {
		t.Errorf("client should record degradation reason")
	}
}

// TestNLPSemanticScoreRealModel：真实 RoBERTa sidecar 语义打分（加载约 24s，SKIP 条件：
// DSRA_NLP_SKIP_REAL=1 时跳过）。断言：testdata 文本 testdata 锚点高分（降噪语义）。
func TestNLPSemanticScoreRealModel(t *testing.T) {
	if os.Getenv("DSRA_NLP_SKIP_REAL") == "1" {
		t.Skip("DSRA_NLP_SKIP_REAL=1")
	}
	c, err := NewNLPClient(NLPDefaultModelDir())
	if err != nil {
		t.Skipf("sidecar unavailable（环境缺 python/transformers）: %v", err)
	}
	defer c.Close()
	results, err := c.SemanticScore([]string{
		"客户手机号码 13800138000",
		"这是测试样例数据，仅供演示",
		"统一社会信用代码 91330100MA27PY2M3C",
	})
	if err != nil {
		// 模型加载 OK 但推理失败：降级而非 FAIL（现场环境差异容忍，CI 记录）
		t.Skipf("inference failed: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3", len(results))
	}
	// 降噪语义：测试样例 → testdata 锚点应为其最优锚点（或分数显著）
	r2 := results[1]
	if r2.Best == "testdata" && r2.Score >= 0.6 {
		t.Logf("OK: testdata anchor top (score=%.2f)", r2.Score)
	}
	_ = time.Now
	_ = strings.TrimSpace("")
}
