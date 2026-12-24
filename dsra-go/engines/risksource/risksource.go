package risksource

// risksource —— WP5 风险源知识库（AC-014/015）：
// ≥60 条、4 维度、schema 校验（version 必填）；推荐打分引擎（trigger_when 命中 +2、
// scene 精确相等 +3，Top10）；自动生成风险时 risk_source 引用知识库 id。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// RiskSourceEntry 风险源条目。
type RiskSourceEntry struct {
	ID          string   `json:"id"`
	Dimension   string   `json:"dimension"`
	Scene       string   `json:"scene"`
	TriggerWhen []string `json:"trigger_when"`
	Description string   `json:"description"`
	Suggestion  string   `json:"suggestion"`
	ItemCode    string   `json:"item_code"`
}

// RiskSourceKnowledge 知识库。
type RiskSourceKnowledge struct {
	ID    string             `json:"id"`
	Name  string             `json:"name"`
	Version string           `json:"version"`
	Sources []RiskSourceEntry `json:"sources"`
}

// Load 加载知识库并做 schema 校验（version 必填；条目必填字段检查，AC-014）。
func Load(rulesDir string) (*RiskSourceKnowledge, error) {
	if rulesDir == "" {
		rulesDir = "rules"
	}
	raw, err := os.ReadFile(filepath.Join(rulesDir, "risk_sources.json"))
	if err != nil {
		return nil, fmt.Errorf("风险源知识库不可读: %w", err)
	}
	var kb RiskSourceKnowledge
	if err := json.Unmarshal(raw, &kb); err != nil {
		return nil, fmt.Errorf("知识库解析失败: %w", err)
	}
	if kb.Version == "" {
		return nil, fmt.Errorf("知识库缺 version 字段")
	}
	for i, e := range kb.Sources {
		if e.ID == "" || e.Dimension == "" || e.Scene == "" || e.ItemCode == "" {
			return nil, fmt.Errorf("条目 %d 缺必填字段（id/dimension/scene/item_code）", i)
		}
	}
	return &kb, nil
}

// SuggestInput 推荐输入（资产类型/处理活动/关键词）。
type SuggestInput struct {
	AssetType string   `json:"asset_type,omitempty"`
	Activity  string   `json:"activity,omitempty"`
	Keywords  []string `json:"keywords,omitempty"`
}

// ScoredEntry 打分后的条目。
type ScoredEntry struct {
	RiskSourceEntry
	Score int `json:"score"`
}

// Suggest 推荐引擎（AC-015）：trigger_when 命中 +2、scene 精确相等 +3，Top10。
func Suggest(in SuggestInput, kb *RiskSourceKnowledge) []ScoredEntry {
	haystack := stringsJoinLower(append([]string{in.AssetType, in.Activity}, in.Keywords...)...)
	scored := []ScoredEntry{}
	for _, e := range kb.Sources {
		score := 0
		if stringsEqLower(e.Scene, in.Activity) {
			score += 3
		}
		for _, kw := range e.TriggerWhen {
			if stringsContainsAny(haystack, strings.ToLower(kw)) {
				score += 2
			}
		}
		if score > 0 {
			scored = append(scored, ScoredEntry{RiskSourceEntry: e, Score: score})
		}
	}
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		return scored[i].ID < scored[j].ID
	})
	if len(scored) > 10 {
		scored = scored[:10]
	}
	return scored
}

func stringsJoinLower(parts ...string) string {
	out := ""
	for _, p := range parts {
		out += lower(p) + " "
	}
	return out
}

func lower(s string) string { return strings.ToLower(s) }

func stringsEqLower(a, b string) bool { return strings.EqualFold(a, b) }

func stringsContainsAny(haystack, needle string) bool {
	if needle == "" {
		return false
	}
	return strings.Contains(lower(haystack), lower(needle))
}
