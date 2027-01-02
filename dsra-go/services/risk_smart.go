package services

// risk_smart.go —— NLP 智能风险评定（4.17.8 用户需求项）：
//
// 大类批量评定时统一"危害×可能性"缺乏区分度（41 条全同值），新增逐条智能判定：
// 	① NLP 层（优先）：sidecar risk_assess（风险语义锚点相似度 → 危害 1-5/可能性 1-3）
//	② 规则层（降级兜底，INV-4）：关键词词表 → 危害/可能性初值（无模型环境完全可用）
// 判定结果作为草稿初值入库（INV-2：AI 结果须评估员复核，可逐条修正），汇总审计。
//
// 降级红线：sidecar 启动失败/超时/DSRA_NLP_SKIP_REAL=1 → 纯规则模式，主流程零影响。

import (
	"fmt"
	"os"
	"strings"

	"dsra-go/engines/layera"
	"dsra-go/models"
	"dsra-go/riskengine"
)

// RiskAdvice 单条风险评定建议。
type RiskAdvice struct {
	Hazard     int    `json:"hazard"`      // 1-5（很低/低/中/较高/很高）
	Likelihood int    `json:"likelihood"`  // 1-3（低/中/高）
	Method     string `json:"method"`      // nlp | rules
	Reason     string `json:"reason"`      // 判定依据（展示给评估员）
}

// SmartOutcome 智能评定结果（逐条，含判定依据）。
type SmartOutcome struct {
	AnalysisOutcome
	Hazard          int      `json:"hazard"`
	Likelihood      int      `json:"likelihood"`
	Method          string   `json:"method"`
	Reason          string   `json:"reason"`
	MatchedSources  []string `json:"matched_sources"` // T6：语义匹配风险源 top3（ID）
}

// 危害关键词词表（高分优先匹配；命中即停）。
var hazardKeywordRules = []struct {
	Keywords []string
	Level    int
}{
	{[]string{"核心数据", "出境", "大规模泄露", "批量个人信息"}, 5},
	{[]string{"特权账户", "双人双岗", "未加密", "弱口令", "越权", "泄露", "脱敏", "挂着权限", "转岗、离职"}, 4},
	{[]string{"制度", "职责", "审计", "监督", "台账", "备份", "应急预案", "分类分级", "资产", "目录", "生命周期", "重点保护", "评测", "评估机构", "意识评估", "保密协议", "专人专岗", "风险监测"}, 3},
	{[]string{"培训", "考核", "宣传", "更新", "维护"}, 2},
}

// 可能性关键词词表（"未/无/缺失"类 → 高可能性；"部分/不完善"类 → 中）。
var likelihoodKeywordRules = []struct {
	Keywords []string
	Level    int
}{
	{[]string{"未建立", "未落实", "未开展", "未设立", "未设置", "未覆盖", "未针对", "未及时", "未明确", "未参与", "未梳理", "未标识", "未标记", "未建设", "未完成", "未划分", "未建立并", "未进行", "未考虑", "未指定", "未签订", "未留存", "缺失"}, 3},
	{[]string{"部分", "不完全", "不完善", "未定期", "不足", "未有效", "不清楚", "欠缺"}, 2},
}

// statementPart 截取风险描述的缺陷陈述部分。新版题库描述为
// “缺陷陈述，根因，各层面存在如下风险：对个人/企业/社会/国家…”四层结构，
// 影响文案含“泄露/核心数据”等高分词，若参与词表评分会把全部风险抬到 h4-h5，
// 因此评分仅作用于陈述部分；旧版短描述无标记则全文参与（行为不变）。
func statementPart(desc string) string {
	if i := strings.Index(desc, "各层面存在如下风险"); i > 0 {
		return desc[:i]
	}
	if i := strings.Index(desc, "各层面"); i > 0 {
		return desc[:i]
	}
	return desc
}

// adviseRule 规则层评定（无 NLP 环境的降级路径，也作为 NLP 失败兜底）。
func adviseRule(desc, category string) RiskAdvice {
	text := statementPart(desc) + " " + category
	hazard := 3 // 管理类缺项默认较高
	for _, rule := range hazardKeywordRules {
		for _, kw := range rule.Keywords {
			if strings.Contains(text, kw) {
				hazard = rule.Level
				goto hazardDone
			}
		}
	}
hazardDone:
	likelihood := 2
	for _, rule := range likelihoodKeywordRules {
		for _, kw := range rule.Keywords {
			if strings.Contains(text, kw) {
				likelihood = rule.Level
				goto likelihoodDone
			}
		}
	}
likelihoodDone:
	if hazard < 1 {
		hazard = 1
	}
	if hazard > 5 {
		hazard = 5
	}
	if likelihood < 1 {
		likelihood = 1
	}
	if likelihood > 3 {
		likelihood = 3
	}
	return RiskAdvice{
		Hazard: hazard, Likelihood: likelihood, Method: "rules",
		Reason: fmt.Sprintf("规则词表：危害=%s、可能性=%s", riskengine.GetHazardLevelName(hazard), riskengine.GetLikelihoodLevelName(likelihood)),
	}
}

// ensureNLP 懒加载 NLP 客户端（首次智能评定时启动 sidecar；失败置 nil 降级）。
// 配置优先级：AI 增强 saved 配置（data/ai_config.json）> 默认探测；智能评定开关关闭时直接禁用。
func (s *RiskService) ensureNLP() *layera.NLPClient {
	s.nlpMu.Lock()
	defer s.nlpMu.Unlock()
	if s.nlpOnce {
		return s.nlp
	}
	s.nlpOnce = true
	if strings.EqualFold(os.Getenv("DSRA_NLP_SKIP_REAL"), "1") {
		return nil // 测试环境跳过真模型
	}
	cfg := LoadAIConfig()
	if !cfg.NLPSmartEnabled {
		return nil // 用户在 AI 增强页关闭智能评定 → 全规则模式
	}
	dir := NLPModelDirFor(cfg)
	if dir == "" {
		return nil
	}
	c, err := layera.NewNLPClient(dir)
	if err != nil {
		s.audit.Log(0, "智能评定", "风险分析", "NLP sidecar 启动失败，降级为规则词表模式："+err.Error(), "降级", "")
		return nil
	}
	s.nlp = c
	return s.nlp
}

// adviseNLP NLP 层评定（texts 与 riskIDs 一一对应；失败返回 nil 由调用方降级）。
func (s *RiskService) adviseNLP(risks []*models.Risk) ([]RiskAdvice, error) {
	c := s.ensureNLP()
	if c == nil {
		return nil, fmt.Errorf("NLP 不可用")
	}
	texts := make([]string, 0, len(risks))
	for _, r := range risks {
		texts = append(texts, r.RiskDescription)
	}
	assessments, err := c.RiskAssess(texts)
	if err != nil {
		return nil, err
	}
	out := make([]RiskAdvice, 0, len(assessments))
	for i, a := range assessments {
		if i >= len(risks) {
			break
		}
		rule := adviseRule(risks[i].RiskDescription, risks[i].RiskCategory)
		out = append(out, fuseAdvice(RiskAdvice{
			Hazard: clampInt(a.Hazard, 1, 5),
			Likelihood: clampInt(a.Likelihood, 1, 3),
			Method: "nlp",
		}, rule))
	}
	return out, nil
}

// fuseAdvice 保守融合（风险评估宁严勿松）：NLP 语义判定与规则词表各取较高值；
// 依据注明两源判定，供评估员复核修正。
func fuseAdvice(nlp, rule RiskAdvice) RiskAdvice {
	h := nlp.Hazard
	if rule.Hazard > h {
		h = rule.Hazard
	}
	l := nlp.Likelihood
	if rule.Likelihood > l {
		l = rule.Likelihood
	}
	return RiskAdvice{
		Hazard: h, Likelihood: l, Method: "nlp",
		Reason: fmt.Sprintf("NLP 语义判定 危害%d/可能性%d ＋ 规则词表 危害%d/可能性%d，保守取高 → 危害%d/可能性%d",
			nlp.Hazard, nlp.Likelihood, rule.Hazard, rule.Likelihood, h, l),
	}
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// AnalyzeBatchSmart 智能批量评定：逐条 NLP/规则判定 危害×可能性 → UPSERT → 明细。
// 与 AnalyzeBatch 的区别：不取统一参数，每条风险独立判定（解决大类批量同值化）。
func (s *RiskService) AnalyzeBatchSmart(userID int64, riskIDs []int64, ip string) ([]*SmartOutcome, error) {
	if len(riskIDs) == 0 {
		return nil, fmt.Errorf("评定范围不能为空")
	}
	risks := make([]*models.Risk, 0, len(riskIDs))
	for _, rid := range riskIDs {
		r, err := s.repo.GetRisk(rid)
		if err != nil {
			return nil, fmt.Errorf("风险 %d 不存在: %w", rid, err)
		}
		risks = append(risks, r)
	}

	// 先尝试 NLP 层（一次性批量请求），失败整体降级规则层
	advices, nlpErr := s.adviseNLP(risks)
	if nlpErr != nil || len(advices) != len(risks) {
		advices = nil
	}

	out := make([]*SmartOutcome, 0, len(riskIDs))
	for i, r := range risks {
		var adv RiskAdvice
		if advices != nil {
			adv = advices[i]
		} else {
			adv = adviseRule(r.RiskDescription, r.RiskCategory)
		}
		score, level := assessProductLevel(adv.Hazard, adv.Likelihood, s.thresholds)
		hName, lName, stdLevel := riskengine.AssessStandard(adv.Hazard, adv.Likelihood)
		if err := s.repo.UpsertAnalysis(r.ID, adv.Hazard, adv.Likelihood, float64(score), level, userID); err != nil {
			return nil, err
		}
		out = append(out, &SmartOutcome{
			AnalysisOutcome: AnalysisOutcome{
				RiskID: r.ID, Score: score, Level: level, StandardLevel: stdLevel,
				HazardName: hName, LikelihoodName: lName,
			},
			Hazard: adv.Hazard, Likelihood: adv.Likelihood,
			Method: adv.Method, Reason: adv.Reason,
		})
	}
	// T6 风险源语义匹配（NLP 可用时）：风险描述 ↔ 风险源库 top3，供处置建议/报告引用
	if advices != nil {
		if kb, kbErr := s.loadRiskSourceKB(); kbErr == nil && len(kb.Sources) > 0 {
			anchors := map[string][]string{}
			for _, e := range kb.Sources {
				samples := []string{e.Description}
				samples = append(samples, e.TriggerWhen...)
				anchors[e.ID] = samples
			}
			texts := make([]string, 0, len(risks))
			for _, r := range risks {
				texts = append(texts, r.RiskDescription)
			}
			if matches, mErr := s.nlp.SimilarityMatch(layera.SimilarityMatchInput{Texts: texts, Anchors: anchors, TopK: 3}); mErr == nil {
				for i, m := range matches {
					if i >= len(out) {
						break
					}
					for _, mm := range m.Matches {
						out[i].MatchedSources = append(out[i].MatchedSources, mm.Label)
					}
				}
			}
		}
	}

	mode := "规则词表"
	if advices != nil {
		mode = "NLP 语义判定"
	}
	s.audit.Log(userID, "保存", "风险分析",
		fmt.Sprintf("智能评定 %d 条风险（%s 模式，逐条判定危害/可能性，草稿待复核）", len(riskIDs), mode),
		"成功", ip)
	return out, nil
}
