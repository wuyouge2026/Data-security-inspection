package layera

// nlp_risk_manual_test.go —— 真模型 RiskAssess 链路验证（需本机模型 + python；
// 无模型环境自动 skip，不阻塞 CI）。

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRiskAssessRealModel(t *testing.T) {
	if os.Getenv("DSRA_NLP_SKIP_REAL") == "1" {
		t.Skip("SKIP_REAL=1 跳过真模型")
	}
	dir := NLPDefaultModelDir()
	if dir == "" {
		t.Skip("模型目录不存在，跳过真模型验证")
	}
	// AUD 补强：skip 守卫补权重文件存在性——目录仅有 README/vocab（权重被
	// gitignore）时此前会走到 sidecar 启动失败而误报。
	weightsOK := false
	for _, w := range []string{"model.safetensors", "pytorch_model.bin"} {
		if _, err := os.Stat(filepath.Join(dir, w)); err == nil {
			weightsOK = true
			break
		}
	}
	if !weightsOK {
		t.Skipf("模型目录 %s 无权重文件（model.safetensors/pytorch_model.bin），跳过真模型验证", dir)
	}
	c, err := NewNLPClient(dir)
	if err != nil {
		t.Fatalf("sidecar 启动: %v", err)
	}
	defer c.Close()

	texts := []string{
		"存在特权账户、关键数据处理岗位未设立双人双岗风险",
		"存在未针对数据安全岗位人员进行专项培训和考核风险",
		"存在数据安全制度缺失或不完善风险",
		"存在转岗、离职人员账号及权限未及时回收处理风险",
	}
	deadline := time.Now().Add(120 * time.Second)
	res, err := c.RiskAssess(texts)
	if time.Now().After(deadline) {
		t.Fatal("整体超时")
	}
	if err != nil {
		t.Fatalf("RiskAssess: %v", err)
	}
	if len(res) != len(texts) {
		t.Fatalf("results = %d (want %d)", len(res), len(texts))
	}
	for i, r := range res {
		if r.Hazard < 1 || r.Hazard > 5 || r.Likelihood < 1 || r.Likelihood > 3 {
			t.Errorf("[%d] 越界: hazard=%d likelihood=%d (%s)", i, r.Hazard, r.Likelihood, r.Text)
		}
		t.Logf("[%d] h=%d(%s) l=%d(%s) %s", i, r.Hazard, r.HazardBest, r.Likelihood, r.LikelihoodBest, r.Text[:20])
	}
}
