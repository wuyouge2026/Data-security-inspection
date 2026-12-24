package compliance

// compliance —— 成熟 DSPM 口径的多合规框架映射（第七轮差距 C-7）：
// 题库 item_code → 公安部归口数据安全标准条款映射：
//   - GB/T 22239-2019 等保 2.0（第三级安全通用要求，8.1.x 条款）
//   - GB/T 37988-2019 DSMM（过程域 PA）
//   - GB/T 39786-2021 密码应用基本要求
//   - 《数据安全法》《个人信息保护法》条款
// 映射规则外置 rules/compliance_mapping.json（version 化，与规则包分发体系一致）。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Standard 标准元信息。
type Standard struct {
	ID     string `json:"id"`
	Issuer string `json:"issuer"`
	Name   string `json:"name"`
}

// MappingRule 单条映射（match 为 item_code 前缀，最长前缀匹配）。
type MappingRule struct {
	Match      string            `json:"match"`
	Dimension  string            `json:"dimension,omitempty"`
	GBT22239   []string          `json:"gbt22239,omitempty"`
	DSMM       []string          `json:"dsmm,omitempty"`
	GBT39786   []string          `json:"gbt39786,omitempty"`
	DSL        []string          `json:"dsl,omitempty"`
	PIPL       []string          `json:"pipl,omitempty"`
}

// ComplianceMapping 映射表。
type ComplianceMapping struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Version     string         `json:"version"`
	Standards   []Standard     `json:"standards"`
	Mappings    []MappingRule  `json:"mappings"`
	FallbackByDimension []MappingRule `json:"fallback_by_dimension,omitempty"`
}

// Load 加载映射表（INV-4：缺失/非法返回明确错误）。
func Load(rulesDir string) (*ComplianceMapping, error) {
	if rulesDir == "" {
		rulesDir = "rules"
	}
	raw, err := os.ReadFile(filepath.Join(rulesDir, "compliance_mapping.json"))
	if err != nil {
		return nil, fmt.Errorf("合规映射表不可读: %w", err)
	}
	var m ComplianceMapping
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("合规映射表解析失败: %w", err)
	}
	if m.Version == "" || len(m.Mappings) == 0 {
		return nil, fmt.Errorf("合规映射表缺 version 或 mappings")
	}
	return &m, nil
}

// ComplianceHit 单评估项的映射命中。
type ComplianceHit struct {
	ItemCode  string            `json:"item_code"`
	MatchType string            `json:"match_type"` // exact | prefix | dimension_fallback
	GBT22239  []string          `json:"gbt22239,omitempty"`
	DSMM      []string          `json:"dsmm,omitempty"`
	GBT39786  []string          `json:"gbt39786,omitempty"`
	DSL       []string          `json:"dsl,omitempty"`
	PIPL      []string          `json:"pipl,omitempty"`
}

// MapForItem 单评估项映射：精确 > 最长前缀 > 维度回退（3-x 首段）。
func (m *ComplianceMapping) MapForItem(itemCode string) (*ComplianceHit, bool) {
	for _, r := range m.Mappings {
		if r.Match == itemCode {
			return toHit(itemCode, "exact", r), true
		}
	}
	// 最长前缀匹配
	prefixes := make([]MappingRule, 0, len(m.Mappings))
	prefixes = append(prefixes, m.Mappings...)
	sort.Slice(prefixes, func(i, j int) bool { return len(prefixes[i].Match) > len(prefixes[j].Match) })
	for _, r := range prefixes {
		if strings.HasPrefix(itemCode, r.Match) {
			return toHit(itemCode, "prefix", r), true
		}
	}
	// 维度回退（首段 "3-x"）
	first := itemCode
	if idx := strings.Index(itemCode, "-"); idx > 0 {
		first = itemCode[:idx]
	}
	for _, r := range m.FallbackByDimension {
		if strings.HasPrefix(first, r.Match) || r.Match == first {
			return toHit(itemCode, "dimension_fallback", r), true
		}
	}
	return nil, false
}

func toHit(itemCode, matchType string, r MappingRule) *ComplianceHit {
	return &ComplianceHit{
		ItemCode: itemCode, MatchType: matchType,
		GBT22239: r.GBT22239, DSMM: r.DSMM, GBT39786: r.GBT39786, DSL: r.DSL, PIPL: r.PIPL,
	}
}

// ReportView 合规映射视图（评估报告附录数据源）：
// 按评估结果聚合 → 每条映射统计覆盖的评估项数与结论分布。
type ComplianceReportRow struct {
	Standard  string   `json:"standard"`
	Clause    string   `json:"clause"`
	ItemCodes []string `json:"item_codes"`
	Pass      int      `json:"pass"`
	Partial   int      `json:"partial"`
	Fail      int      `json:"fail"`
	Unknown   int      `json:"unknown"`
}

// BuildReport 按评估结果聚合合规映射视图。
// verdictByItem: item_code → verdict（pass/partial/fail/not_found/error）。
func BuildReport(m *ComplianceMapping, verdictByItem map[string]string) []ComplianceReportRow {
	rowByKey := map[string]*ComplianceReportRow{}
	var order []string
	keyOf := func(std, clause string) string { return std + "|" + clause }
	add := func(hit *ComplianceHit, lists map[string][]string) {
		for std, clauses := range lists {
			for _, clause := range clauses {
				key := keyOf(std, clause)
				row, ok := rowByKey[key]
				if !ok {
					row = &ComplianceReportRow{Standard: std, Clause: clause}
					rowByKey[key] = row
					order = append(order, key)
				}
				row.ItemCodes = appendUnique(row.ItemCodes, hit.ItemCode)
				switch verdictByItem[hit.ItemCode] {
				case "pass":
					row.Pass++
				case "partial":
					row.Partial++
				case "fail":
					row.Fail++
				default:
					row.Unknown++
				}
			}
		}
	}
	for code := range verdictByItem {
		if hit, ok := m.MapForItem(code); ok {
			add(hit, map[string][]string{
				"GB/T 22239-2019": hit.GBT22239,
				"GB/T 37988-2019": hit.DSMM,
				"GB/T 39786-2021": hit.GBT39786,
				"数据安全法":          hit.DSL,
				"个人信息保护法":        hit.PIPL,
			})
		}
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	out := []ComplianceReportRow{}
	for _, k := range order {
		out = append(out, *rowByKey[k])
	}
	return out
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
