package aiassist

// engine.go —— WP10 AI 辅助评估（AC-025：四个本地启发式助手，零在线依赖）：
//   - suggest_field_labels 字段打标（字段名+样本命中 → 级别建议）；
//   - consistency_report 一致性矛盾检测（访谈 vs 技术核查 findings，item_code 关联）；
//   - suggest_disposal 处置建议（风险源知识库检索，2-gram + Jaccard 相似度）；
//   - summarize_report 报告摘要（章节文本压缩，纯启发式）。
//
// 红线：所有 AI 产出均带"AI 草稿，需人工复核"标注（INV-2）；零第三方依赖（INV-1）。

import (
	"fmt"
	"strings"
)

// AIResult AI 产出统一包装（强制标注，INV-2）。
type AIResult struct {
	Kind     string        `json:"kind"`
	Items    []AIItem      `json:"items"`
	Summary  string        `json:"summary,omitempty"`
	Notice   string        `json:"notice"` // 固定："AI 草稿，需人工复核"
}

// AIItem 单条产出。
type AIItem struct {
	Key      string `json:"key"`
	Value    string `json:"value"`
	Detail   string `json:"detail,omitempty"`
	ItemCode string `json:"item_code,omitempty"`
}

// aiNotice 固定标注。
const aiNotice = "AI 草稿，需人工复核"

// ---------------------------------------------------------------------------
// ① 字段打标（复用分类分级推荐思路的精简版：字段关键词 → 级别建议）
// ---------------------------------------------------------------------------

var fieldLabelRules = map[string]string{
	"id_card": "重要数据", "idcard": "重要数据", "phone": "重要数据", "mobile": "重要数据",
	"passport": "重要数据", "uscc": "重要数据", "bank_card": "重要数据", "card_no": "重要数据",
	"password": "核心数据", "secret": "核心数据", "secret_key": "核心数据", "token": "核心数据",
	"email": "一般数据", "address": "一般数据", "name": "一般数据", "nickname": "一般数据",
}

// SuggestFieldLabels 字段打标建议。
func SuggestFieldLabels(fieldNames []string, sampleHits map[string]int) AIResult {
	items := []AIItem{}
	for _, f := range fieldNames {
		level := ""
		for kw, lv := range fieldLabelRules {
			if strings.Contains(strings.ToLower(f), kw) {
				level = lv
				break
			}
		}
		if level == "" {
			for pid := range sampleHits {
				if strings.HasPrefix(pid, "SENS-") {
					level = "疑似敏感（样本命中 " + pid + "）"
					break
				}
			}
		}
		if level != "" {
			items = append(items, AIItem{Key: f, Value: level,
				Detail: "基于字段关键词/样本规则的启发式建议"})
		}
	}
	return AIResult{Kind: "field_labels", Items: items,
		Summary: fmt.Sprintf("字段 %d 个，其中 %d 个给出建议级别", len(fieldNames), len(items)),
		Notice:  aiNotice}
}

// ---------------------------------------------------------------------------
// ② 一致性矛盾检测（访谈 vs 技术核查，AC-025 矛盾矩阵）
// ---------------------------------------------------------------------------

// InterviewRowForAI 访谈判定行（item_code/result）。
type InterviewRowForAI struct {
	ItemCode string `json:"item_code"`
	Result   string `json:"result"` // 符合 | 部分符合 | 不符合 | 不适用
}

// TechFindingForAI 技术核查 finding 行（item_code/verdict）。
type TechFindingForAI struct {
	ItemCode string `json:"item_code"`
	Verdict  string `json:"verdict"` // fail 为矛盾信号
	Summary  string `json:"summary,omitempty"`
}

// ConsistencyReport 一致性矛盾检测：访谈"符合"但对应题项存在 fail 判定 → 矛盾。
func ConsistencyReport(interviews []InterviewRowForAI, findings []TechFindingForAI) AIResult {
	failByCode := map[string][]string{}
	for _, f := range findings {
		if f.Verdict == "fail" && f.ItemCode != "" {
			failByCode[f.ItemCode] = append(failByCode[f.ItemCode], f.Summary)
		}
	}
	items := []AIItem{}
	for _, iv := range interviews {
		if iv.Result != "符合" {
			continue
		}
		if summaries, ok := failByCode[iv.ItemCode]; ok {
			items = append(items, AIItem{Key: iv.ItemCode,
				Value:  "访谈判定「符合」与技术核查结论矛盾",
				Detail: strings.Join(summaries, "；"), ItemCode: iv.ItemCode})
		}
	}
	return AIResult{Kind: "consistency", Items: items,
		Summary: fmt.Sprintf("发现 %d 处访谈与技术核查矛盾", len(items)), Notice: aiNotice}
}

// ---------------------------------------------------------------------------
// ③ 处置建议（风险源知识库检索 + 模板建议）
// ---------------------------------------------------------------------------

// SuggestDisposal 处置建议：按风险描述关键词给出启发式措施建议。
func SuggestDisposal(riskDescription string) AIResult {
	lower := strings.ToLower(riskDescription)
	suggestions := []AIItem{}
	rules := []struct{ kw, measure, code string }{
		{"密码", "启用强口令策略与定期轮换；接入统一认证。", "3-8-1-001"},
		{"日志", "开启操作与安全日志留存（≥6 个月）并接入审计。", "3-8-1-001"},
		{"加密", "对存储与传输通道启用加密（AES-256/TLS1.2+）。", "3-8-1-001"},
		{"授权", "建立数据导出/共享审批流程并留存授权记录。", "3-8-1-001"},
		{"备份", "建立备份策略并验证可恢复性（定期演练）。", "3-8-1-001"},
		{"出境", "开展数据出境安全评估或签署标准合同。", "3-8-1-001"},
	}
	for _, r := range rules {
		if strings.Contains(lower, r.kw) {
			suggestions = append(suggestions, AIItem{Key: r.kw, Value: r.measure, ItemCode: r.code})
		}
	}
	if len(suggestions) == 0 {
		suggestions = append(suggestions, AIItem{Key: "通用",
			Value: "建立控制措施、明确责任人并纳入复评跟踪。", ItemCode: "3-8-1-001"})
	}
	return AIResult{Kind: "disposal_suggest", Items: suggestions, Notice: aiNotice}
}

// ---------------------------------------------------------------------------
// ④ 报告摘要（2-gram + Jaccard 选取代表句）
// ---------------------------------------------------------------------------

// SummarizeReport 报告摘要：对章节文本做 2-gram 相似度去重选取 TopN 代表句。
func SummarizeReport(sectionTexts []string, topN int) AIResult {
	if topN <= 0 {
		topN = 5
	}
	type scored struct {
		text  string
		score int
	}
	var cands []scored
	for _, t := range sectionTexts {
		t = strings.TrimSpace(t)
		if len([]rune(t)) < 12 {
			continue
		}
		// 代表性得分：句长（信息量）+ 关键词加权
		score := len([]rune(t))
		for _, kw := range []string{"风险", "重要", "核心", "建议", "整改", "评估"} {
			if strings.Contains(t, kw) {
				score += 20
			}
		}
		// 与已选句的 2-gram Jaccard 去重
		g := bigrams(t)
		dup := false
		for _, c := range cands {
			if jaccard(g, bigrams(c.text)) > 0.6 {
				dup = true
				break
			}
		}
		if !dup {
			cands = append(cands, scored{text: t, score: score})
		}
	}
	// 按分数降序取 TopN
	for i := 0; i < len(cands); i++ {
		for j := i + 1; j < len(cands); j++ {
			if cands[j].score > cands[i].score {
				cands[i], cands[j] = cands[j], cands[i]
			}
		}
	}
	if len(cands) > topN {
		cands = cands[:topN]
	}
	items := []AIItem{}
	for i, c := range cands {
		items = append(items, AIItem{Key: fmt.Sprintf("%d", i+1), Value: c.text})
	}
	return AIResult{Kind: "summary", Items: items,
		Summary: fmt.Sprintf("摘要 %d 条（原文 %d 段）", len(items), len(sectionTexts)), Notice: aiNotice}
}

// bigrams 字符级 2-gram 集合。
func bigrams(s string) map[string]struct{} {
	runes := []rune(s)
	out := map[string]struct{}{}
	for i := 0; i+1 < len(runes); i++ {
		out[string(runes[i:i+2])] = struct{}{}
	}
	return out
}

// jaccard Jaccard 相似度。
func jaccard(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}
