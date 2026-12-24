package services

// risk_rewrite.go —— L2 风险描述规范化（M1-T5）：
//
// 访谈生成的风险描述是"问题句"（"是否制定了…？"→"存在XX风险"），语义是控制缺口
// 而非风险后果，不符合 GB/T 45577 风险描述规范。LLM 改写为"威胁 × 脆弱性 → 后果"
// 口径的标准风险句。
// 流程：RewriteRiskDescriptions 返回原/新对照表（不改库）→ 前端对照勾选 →
// ApplyRiskRewrite 逐条应用（写审计）。INV-2：AI 改写须评估员逐条确认。

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"dsra-go/engines/llm"
	"dsra-go/models"
)

// RewriteItem 风险描述改写对照。
type RewriteItem struct {
	RiskID    int64  `json:"risk_id"`
	Original  string `json:"original"`
	Rewritten string `json:"rewritten"`
	Method    string `json:"method"` // llm | keep（LLM 不可用保持原文）
}

const rewriteSystem = "你是单机数据安全风险评估软件内置的风险描述规范化助手。"
const rewritePromptTmpl = `请将以下风险描述改写为符合 GB/T 45577 风险描述规范的标准风险句。
规范口径：一句式"由于<脆弱性/控制缺口>，<威胁源>可能<威胁行为>，导致<后果（对数据/业务/合规的影响）>"。
硬性要求：
1) 不得改变风险事实（不能新增或删除风险内容，只能改表述方式）；
2) 单句陈述，40-80 字，不要"存在XX风险"开头，不要问句；
3) 只输出改写后的句子本身，不要任何解释、引号或前后缀。

风险类别：%s
风险维度：%s
原始描述：%s`

// RewriteRiskDescriptions 批量改写对照（不改库，写审计）。
// 性能：Go 直接并发 HTTP（6 worker）—— 91 条 × 5.8s 串行需 9 分钟，并发后约 1.5 分钟。
func (s *RiskService) RewriteRiskDescriptions(userID int64, riskIDs []int64, ip string) ([]*RewriteItem, error) {
	if len(riskIDs) == 0 {
		return nil, fmt.Errorf("改写范围不能为空")
	}
	risks := make([]*models.Risk, 0, len(riskIDs))
	for _, rid := range riskIDs {
		r, err := s.repo.GetRisk(rid)
		if err != nil {
			return nil, fmt.Errorf("风险 %d 不存在: %w", rid, err)
		}
		risks = append(risks, r)
	}

	cfg := LoadAIConfig()
	apiBase, model, apiKey, timeoutSec := cfg.LLMEffectiveFull()
	llmOn := cfg.LLMEnabled && !strings.EqualFold(os.Getenv("DSRA_LLM_SKIP_REAL"), "1") &&
		!strings.EqualFold(os.Getenv("DSRA_NLP_SKIP_REAL"), "1")

	items := make([]*RewriteItem, len(risks))
	for i, r := range risks {
		items[i] = &RewriteItem{RiskID: r.ID, Original: r.RiskDescription, Method: "keep"}
	}

	if llmOn {
		// 并发 worker pool（6）—— LLM 服务端并发能力通常支持；失败单条降级 keep
		const workers = 6
		type job struct{ idx int; r *models.Risk }
		jobs := make(chan job)
		var wg sync.WaitGroup
		var mu sync.Mutex
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobs {
					prompt := fmt.Sprintf(rewritePromptTmpl, j.r.RiskCategory, j.r.RiskDimension, j.r.RiskDescription)
					ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
					text, err := llm.HTTPChat(ctx, apiBase, model, apiKey, rewriteSystem, prompt, 300, timeoutSec)
					cancel()
					if err == nil && strings.TrimSpace(text) != "" {
						mu.Lock()
						items[j.idx].Rewritten = strings.TrimSpace(text)
						items[j.idx].Method = "llm"
						mu.Unlock()
					}
				}
			}()
		}
		for i, r := range risks {
			jobs <- job{idx: i, r: r}
		}
		close(jobs)
		wg.Wait()
	}

	llmUsed := 0
	for _, it := range items {
		if it.Method == "llm" {
			llmUsed++
		}
		if strings.TrimSpace(it.Rewritten) == "" {
			it.Rewritten = it.Original // 降级：保持原文（评估员可手工修改）
		}
	}
	mode := fmt.Sprintf("LLM 改写 %d 条 / 降级保持原文 %d 条", llmUsed, len(items)-llmUsed)
	s.audit.Log(userID, "生成", "风险识别",
		fmt.Sprintf("风险描述规范化对照生成 %d 条（%s，未入库，待勾选应用）", len(items), mode), "成功", ip)
	return items, nil
}

// ApplyRiskRewrite 单条应用改写结果（写审计；事实校验：新文不得为空且与原文不同）。
func (s *RiskService) ApplyRiskRewrite(userID, riskID int64, newText, ip string) error {
	newText = strings.TrimSpace(newText)
	if newText == "" {
		return fmt.Errorf("改写文本为空")
	}
	r, err := s.repo.GetRisk(riskID)
	if err != nil {
		return fmt.Errorf("风险 %d 不存在: %w", riskID, err)
	}
	if r.RiskDescription == newText {
		return fmt.Errorf("改写文本与原文相同，无需应用")
	}
	if err := s.repo.UpdateRiskDescription(riskID, newText); err != nil {
		return err
	}
	s.audit.Log(userID, "修改", "风险识别",
		fmt.Sprintf("风险 %d 描述已应用 AI 改写：%s → %s", riskID, truncateGen(r.RiskDescription, 60), truncateGen(newText, 60)),
		"成功", ip)
	return nil
}
