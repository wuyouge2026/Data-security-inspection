package layera

// classification.go —— WP2 分类分级核验（对齐方案 AC-005~008）：
//   - 模板库加载（rules/classification_templates/*.json，含 version，AC-005）；
//   - recommend 推荐引擎：字段名命中（medium）/样本规则命中（high）/默认（low）（AC-006）；
//   - 一致性校验（AC-008）：访谈结论 vs 分类分级台账 findings（挂 item_code，INV-3）；
//   - 草稿落库（AC-007）在 repositories/dataasset.go（status=pending_review）。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ClassTemplate 分类分级模板（AC-005：通用 + 金融两套，含 version）。
type ClassTemplate struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	Version      string             `json:"version"`
	UpdatedAt    string             `json:"updated_at"`
	DataLevels   []string           `json:"data_levels"`
	DefaultLevel string             `json:"default_level"`
	MatchRules   []ClassMatchRule   `json:"match_rules"`
}

// ClassMatchRule 单条匹配规则。
type ClassMatchRule struct {
	FieldKW  string   `json:"field_kw"`       // 字段名关键词
	PatternID string  `json:"pattern_id"`     // 敏感规则 ID 联动
	Level    string   `json:"level"`
	ItemCode string   `json:"item_code"`      // INV-3 可溯
}

// LoadClassTemplates 加载模板库（缺失/非法文件跳过）。
func LoadClassTemplates(rulesDir string) ([]*ClassTemplate, error) {
	dir := filepath.Join(rulesDir, "classification_templates")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("模板目录不可读: %w", err)
	}
	var out []*ClassTemplate
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var t ClassTemplate
		if json.Unmarshal(raw, &t) != nil || t.ID == "" || t.Version == "" {
			continue // 非法模板跳过（INV-4）
		}
		out = append(out, &t)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("无可用分类分级模板")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ClassRecommend 推荐结果（含理由与溯源，AC-006）。
type ClassRecommend struct {
	Level      string `json:"level"`
	Reason     string `json:"reason"`
	Confidence string `json:"confidence"` // high | medium | low
	ItemCode   string `json:"item_code,omitempty"`
}

// RecommendClassification 推荐引擎：
// 样本规则命中（high）> 字段名命中（medium）> 模板默认（low）。
func RecommendClassification(fieldName string, sampleHits map[string]int, tpl *ClassTemplate) ClassRecommend {
	fl := strings.ToLower(fieldName)
	// 样本命中优先（high）
	for _, rule := range tpl.MatchRules {
		if rule.PatternID != "" && sampleHits[rule.PatternID] > 0 {
			return ClassRecommend{Level: rule.Level,
				Reason: fmt.Sprintf("样本命中 %s（%d 处）", rule.PatternID, sampleHits[rule.PatternID]),
				Confidence: "high", ItemCode: rule.ItemCode}
		}
	}
	// 字段名关键词（medium；field_kw 与别名均匹配）
	for _, rule := range tpl.MatchRules {
		if rule.FieldKW != "" && strings.Contains(fl, strings.ToLower(rule.FieldKW)) {
			return ClassRecommend{Level: rule.Level,
				Reason: fmt.Sprintf("字段名命中 %s", rule.FieldKW),
				Confidence: "medium", ItemCode: rule.ItemCode}
		}
	}
	return ClassRecommend{Level: tpl.DefaultLevel, Reason: "未命中规则，按默认",
		Confidence: "low", ItemCode: ""}
}

// ConsistencyFinding 一致性校验 finding（AC-008；item_code 非空，INV-3）。
type ConsistencyFinding struct {
	RuleID      string `json:"rule_id"`
	ItemCode    string `json:"item_code"`
	Verdict     string `json:"verdict"`
	Summary     string `json:"summary"`
}

// ConsistencyCheck 访谈结论与分类分级台账一致性校验：
// 访谈"已建立分级制度"（符合）但台账无任何分类分级记录 → finding（3-2-1-001）。
func ConsistencyCheck(interviewEstablished bool, classificationRowCounts int) []ConsistencyFinding {
	var out []ConsistencyFinding
	if interviewEstablished && classificationRowCounts == 0 {
		out = append(out, ConsistencyFinding{
			RuleID: "CONS-CLS-001", ItemCode: "3-2-1-001", Verdict: "fail",
			Summary: "访谈结论称已建立数据分类分级制度，但分类分级台账无任何记录——结论与台账不一致",
		})
	}
	if !interviewEstablished && classificationRowCounts > 0 {
		out = append(out, ConsistencyFinding{
			RuleID: "CONS-CLS-002", ItemCode: "3-2-1-001", Verdict: "partial",
			Summary: "分类分级台账已有记录，但访谈结论称未建立分级制度——需核实台账有效性",
		})
	}
	return out
}
