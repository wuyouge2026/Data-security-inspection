package services

// classify_ai.go —— N6 AI 辅助数据分类分级（M2）：
//
// 现有 RecommendClassification 引擎为纯关键词（样本命中 high > 字段名命中 medium >
// 默认 low）——模板 field_kw 未覆盖的字段直接落"默认 low"。本文件在关键词均未命中
// （confidence=low）时，用 NLP 语义匹配（字段名 ↔ 模板规则锚点）补盲区：
// 命中 → 覆盖为语义推荐（confidence=medium，标注来源）；NLP 不可用 → 原结果不变
// （INV-1/INV-4 降级）。最终分级仍由评估员确认（INV-2）。

import (
	"fmt"
	"strings"

	"dsra-go/engines/layera"
)

// ResetNLP 关闭并重置分类分级 NLP sidecar（AUD-P1-12：配置变更/应用退出时
// 与 RiskService.ResetAI 同步回收，避免孤儿模型进程驻留）。
func (s *ClassifyService) ResetNLP() {
	s.nlpMu.Lock()
	defer s.nlpMu.Unlock()
	if s.nlp != nil {
		s.nlp.Close()
		s.nlp = nil
	}
	s.nlpOnce = false
}

// ensureNLPClassify 分类分级 NLP 懒加载（与 RiskService 同模式；共用 AI 增强页开关）。
func (s *ClassifyService) ensureNLPClassify() *layera.NLPClient {
	s.nlpMu.Lock()
	defer s.nlpMu.Unlock()
	if s.nlpOnce {
		return s.nlp
	}
	s.nlpOnce = true
	cfg := LoadAIConfig()
	if !cfg.NLPSmartEnabled {
		return nil
	}
	dir := NLPModelDirFor(cfg)
	if dir == "" {
		return nil
	}
	c, err := layera.NewNLPClient(dir)
	if err != nil {
		s.audit.Log(0, "语义匹配", "分类分级", "NLP sidecar 启动失败，分类推荐保持关键词模式："+err.Error(), "降级", "")
		return nil
	}
	s.nlp = c
	return s.nlp
}

// enhanceWithNLP 关键词未命中（low）时 NLP 语义匹配模板规则。
// anchors：label = "rule:<下标>"，样例 = field_kw 派生短语（关键词本身 + 常见字段语义变体）。
func (s *ClassifyService) enhanceWithNLP(fieldName string, tpl *layera.ClassTemplate, rec *layera.ClassRecommend) {
	if rec.Confidence != "low" || len(tpl.MatchRules) == 0 {
		return
	}
	c := s.ensureNLPClassify()
	if c == nil {
		return
	}
	anchors := map[string][]string{}
	for i, rule := range tpl.MatchRules {
		kw := strings.TrimSpace(rule.FieldKW)
		if kw == "" {
			continue
		}
		anchors[fmt.Sprintf("rule:%d", i)] = []string{
			kw, kw + "字段", kw + "数据", kw + "信息",
		}
	}
	if len(anchors) == 0 {
		return
	}
	matches, err := c.SimilarityMatch(layera.SimilarityMatchInput{
		Texts: []string{fieldName}, Anchors: anchors, TopK: 1,
	})
	if err != nil || len(matches) == 0 || len(matches[0].Matches) == 0 {
		return
	}
	best := matches[0].Matches[0]
	if !strings.HasPrefix(best.Label, "rule:") {
		return
	}
	var idx int
	if _, err := fmt.Sscanf(best.Label, "rule:%d", &idx); err != nil || idx < 0 || idx >= len(tpl.MatchRules) {
		return
	}
	rule := tpl.MatchRules[idx]
	rec.Level = rule.Level
	rec.ItemCode = rule.ItemCode
	rec.Confidence = "medium"
	rec.Reason = fmt.Sprintf("NLP 语义匹配命中规则关键词 %q（相似度 %.2f）", rule.FieldKW, best.Score)
}
