package services

// disposal_ai.go —— L1 处置建议生成（M1-T4）：
//
// 输入风险（描述/类别/维度）→ WP5 风险源知识库关键词推荐（Suggestion 模板）→
// LLM 个性化生成 3-5 条具体措施（仅基于输入材料，禁止引用外部条款，防幻觉）。
// 降级：LLM 未启用/不可达 → 直接返回风险源 Suggestion 原文（method=template）。
// 合规（INV-2）：返回建议文本由前端填充处置表单，评估员确认后走 SaveDisposal 入库——
// 本函数不直接写 risk_disposal。

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"dsra-go/engines/layera"
	"dsra-go/engines/llm"
	"dsra-go/engines/risksource"
)

// DisposalAdvice 处置建议生成结果。
type DisposalAdvice struct {
	RiskID       int64  `json:"risk_id"`
	Suggestion   string `json:"suggestion"`    // 建议文本（填入处置措施表单）
	Method       string `json:"method"`        // llm | template（降级）
	RiskSourceID string `json:"risk_source_id"`
	Reason       string `json:"reason"`        // 生成依据说明
}

// loadRiskSourceKB 风险源知识库加载（rules 目录与 layera 同源解析）。
func (s *RiskService) loadRiskSourceKB() (*risksource.RiskSourceKnowledge, error) {
	rulesDir := rulesDirFor()
	if rulesDir == "" {
		rulesDir = "../rules"
	}
	return risksource.Load(rulesDir)
}

// GenerateDisposalSuggestion 单条风险的处置建议生成（写审计）。
func (s *RiskService) GenerateDisposalSuggestion(userID, riskID int64, ip string) (*DisposalAdvice, error) {
	r, err := s.repo.GetRisk(riskID)
	if err != nil {
		return nil, fmt.Errorf("风险 %d 不存在: %w", riskID, err)
	}

	// 风险源推荐：优先 NLP 语义匹配（与智能评定明细同口径），降级关键词打分
	kb, kbErr := s.loadRiskSourceKB()
	var srcEntry *risksource.RiskSourceEntry
	var srcMethod string
	if kbErr == nil && len(kb.Sources) > 0 {
		if c := s.ensureNLP(); c != nil {
			anchors := map[string][]string{}
			for _, e := range kb.Sources {
				samples := []string{e.Description}
				samples = append(samples, e.TriggerWhen...)
				anchors[e.ID] = samples
			}
			if matches, mErr := c.SimilarityMatch(layera.SimilarityMatchInput{
				Texts: []string{r.RiskDescription}, Anchors: anchors, TopK: 1,
			}); mErr == nil && len(matches) > 0 && len(matches[0].Matches) > 0 {
				topID := matches[0].Matches[0].Label
				for i := range kb.Sources {
					if kb.Sources[i].ID == topID {
						srcEntry = &kb.Sources[i]
						srcMethod = "NLP 语义匹配"
						break
					}
				}
			}
		}
		if srcEntry == nil {
			scored := risksource.Suggest(risksource.SuggestInput{
				Keywords: []string{r.RiskDescription, r.RiskCategory, r.RiskDimension},
			}, kb)
			if len(scored) > 0 && scored[0].Score > 0 {
				srcEntry = &scored[0].RiskSourceEntry
				srcMethod = "关键词匹配"
			}
		}
	}

	base := "完成整改以降低该风险。"
	if srcEntry != nil && strings.TrimSpace(srcEntry.Suggestion) != "" {
		base = srcEntry.Suggestion
	}
	_ = srcMethod // 审计/返回文案中已体现

	adv := &DisposalAdvice{RiskID: riskID, Method: "template", Suggestion: base}
	if srcEntry != nil {
		adv.RiskSourceID = srcEntry.ID
	}

	// LLM 个性化生成（启用且可用时；直连 HTTP 单条 5-30s）
	if cfg := LoadAIConfig(); cfg.LLMEnabled && !strings.EqualFold(os.Getenv("DSRA_LLM_SKIP_REAL"), "1") &&
		!strings.EqualFold(os.Getenv("DSRA_NLP_SKIP_REAL"), "1") {
		apiBase, model, apiKey, timeoutSec := cfg.LLMEffectiveFull()
		prompt := fmt.Sprintf(
			"你是数据安全风险评估专家。请针对以下风险，基于给定的建议模板，生成 3-5 条具体、可执行的处置措施。\n"+
				"要求：1) 每条一行、以数字编号；2) 只能基于模板建议与风险事实展开，不得引用任何外部标准条款；"+
				"3) 措施须具体到可落地（明确做什么、怎么做），不要空泛表述。\n\n"+
				"风险维度：%s\n风险类别：%s\n风险描述：%s\n建议模板：%s\n\n请直接输出编号列表，不要任何前言或解释。",
				r.RiskDimension, r.RiskCategory, r.RiskDescription, base)
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
		text, err := llm.HTTPChat(ctx, apiBase, model, apiKey,
			"你是单机数据安全风险评估软件内置的处置建议生成助手。", prompt, 600, timeoutSec)
		cancel()
		if err == nil && strings.TrimSpace(text) != "" {
			adv.Suggestion = strings.TrimSpace(text)
			adv.Method = "llm"
			srcID := "未命中"
			if srcEntry != nil {
				srcID = srcEntry.ID // 修复：ifStr 参数会无条件求值，srcEntry 为 nil 时 .ID 直接 panic
			}
			adv.Reason = "LLM 生成（融合风险源模板" + srcID + "，推荐方式=" + srcMethod + "）"
		} else {
			adv.Reason = "LLM 不可用（" + errReason(err) + "），已按风险源库模板返回"
		}
	} else {
		adv.Reason = "LLM 未启用（AI 增强页可开启），已按风险源库模板返回"
	}

	s.audit.Log(userID, "生成", "风险处置",
		fmt.Sprintf("风险 %d 处置建议生成（%s 模式，风险源 %s）", riskID, adv.Method, adv.RiskSourceID),
		"成功（建议文本，待评估员确认保存）", ip)
	return adv, nil
}

func ifStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

func errReason(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if len([]rune(msg)) > 80 {
		msg = string([]rune(msg)[:80]) + "…"
	}
	return msg
}
