package services

// policy.go —— 策略模板（对齐 Python policy_engine.py）：
//	rules/policy.json 约束深度核查的侵入性上限与威胁规则开关，
//	DepthService.Run 执行期统一应用（策略优先于调用方参数）。
//
//	{
//	  "probe_level_cap": "standard",        // passive|standard|deep：层次B/主动项侵入性上限
//	  "threat_rule_excludes": ["IDS-MINER"] // 威胁检测排除的规则 ID
//	}

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// ProbeLevelCapOrder 侵入性等级序（用于上限钳制）。
var probeLevelCapOrder = map[string]int{"passive": 0, "standard": 1, "deep": 2}

// ToolPolicy 策略结构。
type ToolPolicy struct {
	ProbeLevelCap      string   `json:"probe_level_cap"`
	ThreatRuleExcludes []string `json:"threat_rule_excludes"`
}

// DefaultToolPolicy 默认策略（与 Python DEFAULT 一致：不限制、不排除）。
func DefaultToolPolicy() ToolPolicy {
	return ToolPolicy{ProbeLevelCap: "deep", ThreatRuleExcludes: []string{}}
}

// PolicyService 策略模板服务。
type PolicyService struct {
	rulesDirFn func() string
	audit      *AuditService
}

// SetRulesDirFn 注入规则目录。
func (s *PolicyService) SetRulesDirFn(fn func() string) { s.rulesDirFn = fn }

func (s *PolicyService) rulesDir() string {
	if s.rulesDirFn != nil {
		return s.rulesDirFn()
	}
	if v := os.Getenv("DSRA_RULES_DIR"); v != "" {
		return v
	}
	return "rules"
}

// policyPath 策略文件路径。
func (s *PolicyService) policyPath() string {
	return filepath.Join(s.rulesDir(), "policy.json")
}

// Get 读取策略（缺失/非法回退默认）。
func (s *PolicyService) Get() ToolPolicy {
	policy := DefaultToolPolicy()
	raw, err := os.ReadFile(s.policyPath())
	if err != nil {
		return policy
	}
	var loaded ToolPolicy
	if json.Unmarshal(raw, &loaded) != nil {
		return policy
	}
	if _, ok := probeLevelCapOrder[loaded.ProbeLevelCap]; ok {
		policy.ProbeLevelCap = loaded.ProbeLevelCap
	}
	if len(loaded.ThreatRuleExcludes) > 0 {
		policy.ThreatRuleExcludes = loaded.ThreatRuleExcludes
	}
	return policy
}

// CapProbeLevel 按策略钳制探测级别（level > cap 时降为 cap）。
func (p ToolPolicy) CapProbeLevel(level string) string {
	lv, ok := probeLevelCapOrder[level]
	if !ok {
		level = "standard"
		lv = probeLevelCapOrder[level]
	}
	capLv, okCap := probeLevelCapOrder[p.ProbeLevelCap]
	if !okCap {
		capLv = probeLevelCapOrder["deep"]
	}
	if lv > capLv {
		return p.ProbeLevelCap
	}
	return level
}

// ExcludeSet 威胁规则排除集合（nil = 不排除）。
func (p ToolPolicy) ExcludeSet() map[string]bool {
	if len(p.ThreatRuleExcludes) == 0 {
		return nil
	}
	set := make(map[string]bool, len(p.ThreatRuleExcludes))
	for _, id := range p.ThreatRuleExcludes {
		set[id] = true
	}
	return set
}

// Save 写回策略文件（写审计）。
func (s *PolicyService) Save(userID int64, policy ToolPolicy, ip string) error {
	if _, ok := probeLevelCapOrder[policy.ProbeLevelCap]; !ok {
		return fmt.Errorf("非法的 probe_level_cap：%s（passive/standard/deep）", policy.ProbeLevelCap)
	}
	data, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return err
	}
	path := s.policyPath()
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	if s.audit != nil {
		s.audit.Log(userID, "配置", "策略模板",
			fmt.Sprintf("策略已保存：侵入性上限 %s，威胁排除 %d 条",
				policy.ProbeLevelCap, len(policy.ThreatRuleExcludes)),
			"成功", ip)
	}
	return nil
}
