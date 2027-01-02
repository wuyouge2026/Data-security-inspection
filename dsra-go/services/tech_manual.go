package services

// tech_manual.go —— 技术核查"现场核查模式"（落地改进：客户不交原始文件）：
//
// 现场评估中客户通常不允许检查方带走 MySQL 配置/账号导出/日志等原始文件，只允许
// 到现场查看。本模式把规则集条目转换为**现场核查清单**（每条规则含核查位置/判定
// 标准/整改指引——规则集条目本身已含全部要素：section+key 核查位置、op+values/
// banned 判定标准、advice 整改指引），评估员现场逐项核对 → 填判定 + 备注 →
// 提交 → 复核确认 → 三源生成风险（与文件取证完全复用同一链路）。
//
// findings 结构与文件取证对齐（CheckFinding 数组：verdict ∈ pass/partial/fail/
// not_applicable），三源生成按 verdict 过滤（fail/partial/error 才生成风险）。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"dsra-go/engines/layera"
)

// ManualRuleSetMeta 可用于现场核查的规则集（rules 目录 JSON 元信息）。
type ManualRuleSetMeta struct {
	FileName  string `json:"file_name"`
	RuleSet   string `json:"rule_set"`
	CheckType string `json:"check_type"`
	Count     int    `json:"count"`
}

// ManualRuleSetList 列出可用于现场核查的规则集。
func (s *TechCheckService) ListManualRuleSets() ([]ManualRuleSetMeta, error) {
	rulesDir := rulesDirFor()
	if rulesDir == "" {
		return nil, fmt.Errorf("规则目录未找到")
	}
	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []ManualRuleSetMeta
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(rulesDir, name))
		if err != nil {
			continue
		}
		var rs struct {
			RuleSet   string `json:"rule_set"`
			CheckType string `json:"check_type"`
			Rules     []json.RawMessage `json:"rules"`
		}
		if json.Unmarshal(data, &rs) != nil || rs.RuleSet == "" {
			continue
		}
		out = append(out, ManualRuleSetMeta{
			FileName: name, RuleSet: rs.RuleSet, CheckType: rs.CheckType, Count: len(rs.Rules),
		})
	}
	return out, nil
}

// manualCheckItem 现场核查清单条目（findings JSON 元素，与 CheckFinding 字段对齐）。
type manualCheckItem struct {
	RuleID    string `json:"rule_id"`
	RuleName  string `json:"rule_name"`
	ItemCode  string `json:"item_code"`
	Location  string `json:"location"`             // 核查位置（文件/section/键 或 核对方式）
	Standard  string `json:"standard"`             // 判定标准（期望值/禁止值）
	Advice    string `json:"advice"`               // 整改指引/核查说明
	Verdict   string `json:"verdict"`              // pass | partial | fail | not_applicable（现场填写）
	VerdictLabel string `json:"verdict_label"`     // 中文判定
	Detail    string `json:"detail"`               // 现场备注
}

// manualRuleSetWhiteList 依据 rules 目录实际文件构建白名单（审计修复 #6：
// fileName 来自前端，禁止路径分隔符/父目录引用，且必须命中 rules 目录现存文件）。
func manualRuleSetWhiteList(rulesDir string) (map[string]bool, error) {
	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		return nil, err
	}
	wl := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		// 目录直读文件名天然不含路径分隔符；再防御一次父目录引用
		if !strings.Contains(name, "..") && !strings.ContainsAny(name, `/\\`) {
			wl[name] = true
		}
	}
	return wl, nil
}

// GenerateManualChecklist 由规则集生成现场核查清单（存 tech_check_results，pending_review）。
func (s *TechCheckService) GenerateManualChecklist(userID, projectID int64, fileName, ip string) (map[string]any, error) {
	rulesDir := rulesDirFor()
	if rulesDir == "" {
		return nil, fmt.Errorf("规则目录未找到")
	}
	// 路径穿越防护：文件名白名单（必须为 rules 目录现存 JSON 文件）
	if strings.ContainsAny(fileName, `/\\`) || strings.Contains(fileName, "..") ||
		filepath.Base(fileName) != fileName {
		return nil, fmt.Errorf("非法规则集文件名: %q", fileName)
	}
	wl, err := manualRuleSetWhiteList(rulesDir)
	if err != nil {
		return nil, fmt.Errorf("规则目录读取失败: %w", err)
	}
	if !wl[fileName] {
		return nil, fmt.Errorf("规则集 %q 不存在（请从现场核查规则清单中选择）", fileName)
	}
	data, err := os.ReadFile(filepath.Join(rulesDir, fileName))
	if err != nil {
		return nil, fmt.Errorf("规则集读取失败: %w", err)
	}
	var rs struct {
		RuleSet   string            `json:"rule_set"`
		CheckType string            `json:"check_type"`
		Rules     []json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("规则集解析失败: %w", err)
	}
	if len(rs.Rules) == 0 {
		return nil, fmt.Errorf("规则集无条目")
	}

	items := make([]manualCheckItem, 0, len(rs.Rules))
	for _, raw := range rs.Rules {
		var r map[string]any
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		str := func(k string) string { v, _ := r[k].(string); return strings.TrimSpace(v) }
		name := str("name")
		if name == "" {
			name = str("id")
		}
		item := manualCheckItem{
			RuleID:   str("id"),
			RuleName: name,
			ItemCode: str("item_code"),
			Advice:   str("advice"),
		}
		// 核查位置与判定标准（按规则类型组装）
		section, key := str("section"), str("key")
		rtype, _ := r["type"].(string)
		switch rtype {
		case "kv":
			if section != "" {
				item.Location = fmt.Sprintf("配置文件 %s 段 → 键 %s", section, key)
			} else {
				item.Location = fmt.Sprintf("配置键 %s", key)
			}
			if vals, ok := r["values"].([]any); ok && len(vals) > 0 {
				vs := make([]string, 0, len(vals))
				for _, v := range vals {
					vs = append(vs, fmt.Sprintf("%v", v))
				}
				item.Standard = fmt.Sprintf("键值应 ∈ [%s]", strings.Join(vs, "/"))
			}
			if banned, ok := r["banned"].([]any); ok && len(banned) > 0 {
				bs := make([]string, 0, len(banned))
				for _, v := range banned {
					bs = append(bs, fmt.Sprintf("%v", v))
				}
				item.Standard += fmt.Sprintf("；禁用值 [%s]", strings.Join(bs, "/"))
			}
			if strong, ok := r["required_strong"].([]any); ok && len(strong) > 0 {
				ss := make([]string, 0, len(strong))
				for _, v := range strong {
					ss = append(ss, fmt.Sprintf("%v", v))
				}
				item.Standard += fmt.Sprintf("；须含强配置 [%s]", strings.Join(ss, "/"))
			}
		case "table_rows":
			if cond, ok := r["row_condition"].(map[string]any); ok {
				conds := []string{}
				for k, v := range cond {
					conds = append(conds, fmt.Sprintf("%s=%v", k, v))
				}
				item.Location = "逐行核对该表记录"
				item.Standard = "存在满足 [" + strings.Join(conds, " 且 ") + "] 的记录即为不合规"
			}
		case "content":
			item.Location = "内容逐段核对"
			if pat, ok := r["pattern"].(string); ok && pat != "" {
				item.Standard = "按特征核对：" + truncateGen(pat, 80)
			}
		default:
			item.Location = "按规则说明现场核对"
		}
		if item.Standard == "" {
			item.Standard = "按整改指引现场核对，记录实际情况"
		}
		items = append(items, item)
	}

	// 组装 findings JSON（与文件取证 CheckFinding 数组结构对齐，verdict 留空待填）
	findings := make([]map[string]any, 0, len(items))
	for _, it := range items {
		findings = append(findings, map[string]any{
			"rule_id": it.RuleID, "rule_name": it.RuleName, "item_code": it.ItemCode,
			"location": it.Location, "standard": it.Standard, "advice": it.Advice,
			"verdict": "", "detail": "",
		})
	}
	fj, _ := json.Marshal(findings)
	checkType := "manual_" + strings.TrimSuffix(fileName, ".json")
	id, err := s.repo.SaveTechCheckResult(projectID, checkType, "manual",
		"现场核查清单-"+rs.RuleSet, "", rs.RuleSet, "",
		fmt.Sprintf("现场核查清单（%d 项，客户现场逐项核对，无需提供原始文件）", len(items)),
		"", string(fj), "", userID)
	if err != nil {
		return nil, err
	}
	s.audit.Log(userID, "生成", "技术核查",
		fmt.Sprintf("项目 %d 生成现场核查清单 %d 项（规则集 %s，结果 #%d）", projectID, len(items), rs.RuleSet, id),
		"成功", ip)
	return map[string]any{"result_id": id, "check_type": checkType, "count": len(items), "items": findings}, nil
}

// SaveManualChecklist 保存现场核查填写结果（判定/备注回写 findings；verdict 映射与文件取证一致）。
func (s *TechCheckService) SaveManualChecklist(userID, resultID int64, itemsJSON, ip string) (map[string]any, error) {
	rec, err := s.repo.GetTechCheckResult(resultID)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(rec.CheckType, "manual_") {
		return nil, fmt.Errorf("结果 %d 不是现场核查清单", resultID)
	}
	// AUD-P2-12：复核状态机保护——confirmed 结果不可被静默改写（须先驳回）。
	if rec.ReviewStatus == "confirmed" {
		return nil, fmt.Errorf("结果 %d 已复核确认，不可改写；请先驳回后再修改", resultID)
	}
	// verdict 中文 → 引擎枚举映射
	m := map[string]string{"符合": "pass", "部分符合": "partial", "不符合": "fail", "不适用": "not_applicable",
		"pass": "pass", "partial": "partial", "fail": "fail", "not_applicable": "not_applicable"}
	var incoming []map[string]any
	if err := json.Unmarshal([]byte(itemsJSON), &incoming); err != nil {
		return nil, fmt.Errorf("清单解析失败: %w", err)
	}
	filled := 0
	var findings []map[string]any
	for _, in := range incoming {
		verdict := strings.TrimSpace(fmt.Sprintf("%v", in["verdict"]))
		if mapped, ok := m[verdict]; ok {
			verdict = mapped
		}
		if verdict == "pass" || verdict == "partial" || verdict == "fail" || verdict == "not_applicable" {
			filled++
		}
		findings = append(findings, map[string]any{
			"rule_id": in["rule_id"], "rule_name": in["rule_name"], "item_code": in["item_code"],
			"location": in["location"], "standard": in["standard"], "advice": in["advice"],
			"verdict": verdict, "verdict_label": verdictCN(verdict), "detail": fmt.Sprintf("%v", in["detail"]),
		})
	}
	fj, _ := json.Marshal(findings)
	if err := s.repo.UpdateFindings(resultID, string(fj)); err != nil {
		return nil, err
	}
	s.audit.Log(userID, "保存", "技术核查",
		fmt.Sprintf("现场核查清单 #%d 保存：已填判定 %d 条", resultID, filled), "成功", ip)
	return map[string]any{"filled": filled, "total": len(findings)}, nil
}

func verdictCN(v string) string {
	return map[string]string{"pass": "符合", "partial": "部分符合", "fail": "不符合",
		"not_applicable": "不适用", "not_found": "需人工核查", "error": "核查异常"}[v]
}

// GetManualChecklist 读取现场核查清单（findings JSON 透传）。
func (s *TechCheckService) GetManualChecklist(resultID int64) (map[string]any, error) {
	rec, err := s.repo.GetTechCheckResult(resultID)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(rec.CheckType, "manual_") {
		return nil, fmt.Errorf("结果 %d 不是现场核查清单", resultID)
	}
	return map[string]any{
		"result_id": rec.ID, "check_type": rec.CheckType, "review_status": rec.ReviewStatus,
		"findings": json.RawMessage(rec.Findings),
	}, nil
}

var _ = layera.CheckFinding{}
