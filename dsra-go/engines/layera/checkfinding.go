package layera

import (
	"dsra-go/engines"
)

// 层次 A 通用核查结果结构（对齐 Python tech_check_engine.CheckFinding /
// TechCheckResult / serialize_result 三层结构）。判定五态复用 engines 常量。

// VerdictLabel 判定中文标签（对齐 VERDICT_LABELS）。
func VerdictLabel(verdict string) string {
	switch verdict {
	case engines.VerdictPass:
		return "符合"
	case engines.VerdictPartial:
		return "部分符合"
	case engines.VerdictFail:
		return "不符合"
	case engines.VerdictNotFound:
		return "需人工核查"
	case engines.VerdictError:
		return "核查异常"
	}
	return verdict
}

// CheckFinding 单条规则核查发现（对齐 Python CheckFinding.to_dict 字段）。
type CheckFinding struct {
	RuleID       string `json:"rule_id"`
	RuleName     string `json:"rule_name"`
	ItemCode     string `json:"item_code"`
	Verdict      string `json:"verdict"`
	VerdictLabel string `json:"verdict_label"`
	Detail       string `json:"detail"`
	Advice       string `json:"advice"`
}

// TechCheckResult 一次技术核查的完整结果。
type TechCheckResult struct {
	CheckType      string         `json:"check_type"`
	FileName       string         `json:"file_name"`
	FileHash       string         `json:"file_hash"`
	RuleSetNames   []string       `json:"rule_set_names"`
	RuleSetVersion string         `json:"rule_set_version"`
	Summary        map[string]int `json:"summary"`
	ItemVerdicts   map[string]any `json:"item_verdicts"`
	Findings       []CheckFinding `json:"findings"`
	FileError      string         `json:"file_error,omitempty"`
}

// Summarize 汇总各判定数量（对齐 TechCheckResult.summary）。
func (r *TechCheckResult) Summarize() map[string]int {
	counts := map[string]int{
		engines.VerdictPass: 0, engines.VerdictPartial: 0, engines.VerdictFail: 0,
		engines.VerdictNotFound: 0, engines.VerdictError: 0,
	}
	for _, f := range r.Findings {
		counts[f.Verdict]++
	}
	counts["total"] = len(r.Findings)
	return counts
}

// computeItemVerdicts 题项级聚合：同一题项取最差判定（对齐 TechCheckResult.item_verdicts）。
func (r *TechCheckResult) computeItemVerdicts() map[string]any {
	type slot struct {
		verdict string
		ruleIDs []string
		details []string
		advice  string
	}
	order := []string{}
	slots := map[string]*slot{}
	for _, f := range r.Findings {
		if f.ItemCode == "" {
			continue
		}
		s, ok := slots[f.ItemCode]
		if !ok {
			s = &slot{verdict: engines.VerdictPass}
			slots[f.ItemCode] = s
			order = append(order, f.ItemCode)
		}
		if worstOf(s.verdict, f.Verdict) == f.Verdict && f.Verdict != s.verdict {
			s.verdict = f.Verdict
		}
		has := false
		for _, id := range s.ruleIDs {
			if id == f.RuleID {
				has = true
				break
			}
		}
		if !has {
			s.ruleIDs = append(s.ruleIDs, f.RuleID)
		}
		if f.Detail != "" {
			dup := false
			for _, d := range s.details {
				if d == f.Detail {
					dup = true
					break
				}
			}
			if !dup {
				s.details = append(s.details, f.Detail)
			}
		}
		if f.Advice != "" {
			s.advice = f.Advice
		}
	}
	out := map[string]any{}
	for _, code := range order {
		s := slots[code]
		joined := ""
		if len(s.details) > 5 {
			s.details = s.details[:5]
		}
		for i, d := range s.details {
			if i > 0 {
				joined += "；"
			}
			joined += d
		}
		out[code] = map[string]any{
			"verdict":       s.verdict,
			"verdict_label": VerdictLabel(s.verdict),
			"rule_ids":      s.ruleIDs,
			"details":       s.details,
			"advice":        s.advice,
			"detail":        joined,
		}
	}
	return out
}

// Serialize 对齐 Python serialize_result 三层结构。
func (r *TechCheckResult) Serialize() map[string]any {
	if r.Summary == nil {
		r.Summary = r.Summarize()
	}
	if r.ItemVerdicts == nil {
		r.ItemVerdicts = r.computeItemVerdicts()
	}
	return map[string]any{
		"check_type":       r.CheckType,
		"file_name":        r.FileName,
		"file_hash":        r.FileHash,
		"rule_set_names":   r.RuleSetNames,
		"rule_set_version": r.RuleSetVersion,
		"summary":          r.Summary,
		"item_verdicts":    r.ItemVerdicts,
		"findings":         r.Findings,
		"file_error":       r.FileError,
	}
}

var verdictOrder = map[string]int{
	engines.VerdictPass: 0, engines.VerdictPartial: 1, engines.VerdictNotFound: 2,
	engines.VerdictFail: 3, engines.VerdictError: 4,
}

// worstOf 返回两者中更差（severity 数值更大）的判定，对齐 VERDICT_SEVERITY。
func worstOf(a, b string) string {
	if verdictOrder[a] >= verdictOrder[b] {
		return a
	}
	return b
}
