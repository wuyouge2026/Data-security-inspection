package services

// wp_round7.go —— 第七轮差距修复服务层：
// ① 调度器执行分派（RunDueJobs 由 SchedulerService 承担，此处注入依赖）
// ③ 资产级风险聚合评分（AssetScoreService 已有）
// ④ 数据源自动枚举 → 资产台账草稿（组件 stdio-json-v1 调用）
// ⑤ 合规映射视图（compliance 引擎 + 评估结果聚合）

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"dsra-go/engines/compliance"
	"dsra-go/models"
	"dsra-go/repositories"
)

// EnumerationService 数据源自动枚举服务（WP-第七轮 D-2）。
type EnumerationService struct {
	components *ComponentService
	assetRepo  *repositories.AssetRepo
	audit      *AuditService
}

// EnumerateRequest 枚举请求。
type EnumerationRequest struct {
	Component string           `json:"component"` // mysql_scan | pg_scan | kingbase_scan
	Host      string           `json:"host"`
	Port      int              `json:"port"`
	Database  string           `json:"database,omitempty"`
	Accounts  []map[string]any `json:"accounts,omitempty"`
	ScopeRef  string           `json:"scope_ref"` // 授权范围凭证（主动探测红线，与层次B/抓包口径一致）
}

// EnumerateAndDraft 枚举库表列并自动转结构化资产台账草稿（status 语义沿用台账；
// 每列一条 structured 记录，app_system=<host:port>，写审计）。
func (s *EnumerationService) EnumerateAndDraft(userID, projectID int64, req EnumerationRequest, ip string) (map[string]any, error) {
	// 修复 P2：数据源枚举含真实登录尝试（可携带弱口令账户），与层次B/抓包
	// 同属主动探测，必须持有授权凭证（scope_ref）方可执行。
	if strings.TrimSpace(req.ScopeRef) == "" {
		if s.audit != nil {
			s.audit.Log(userID, "授权确认", "数据源枚举",
				fmt.Sprintf("项目 %d 对 %s 枚举被拒绝：授权凭证缺失", projectID, req.Host), "失败：未授权", ip)
		}
		return nil, fmt.Errorf("未提供授权范围凭证（scope_ref）：主动枚举必须在书面授权范围内执行")
	}
	if req.Component == "" || req.Host == "" {
		return nil, fmt.Errorf("component/host 为必填项")
	}
	// AUD-P1-08：组件名白名单前置校验（RunComponent 内亦有同口径防御）。
	if !validComponentName(req.Component) {
		return nil, fmt.Errorf("组件名非法：%q", req.Component)
	}
	raw, err := s.components.RunComponent(req.Component, req, 60*time.Second)
	if err != nil {
		return nil, fmt.Errorf("枚举组件执行失败: %w", err)
	}
	var resp struct {
		OK         bool     `json:"ok"`
		Error      string   `json:"error,omitempty"`
		Diagnostic string   `json:"diagnostic,omitempty"`
		Databases  []string `json:"databases,omitempty"`
		Tables     []struct {
			Database string `json:"database"`
			Table    string `json:"table"`
			Columns  []struct {
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"columns,omitempty"`
		} `json:"tables,omitempty"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("组件响应解析失败: %w", err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("枚举失败：%s%s", resp.Error, resp.Diagnostic)
	}
	created := 0
	appSystem := fmt.Sprintf("%s:%d", req.Host, req.Port)
	for _, t := range resp.Tables {
		for _, col := range t.Columns {
			if _, derr := s.assetRepo.SaveAssetRow(projectID, "structured", map[string]any{
				"app_system":        appSystem,
				"database_name":     t.Database,
				"table_name":        t.Table,
				"field_name":        col.Name,
				"field_description": fmt.Sprintf("类型 %s（数据源自动枚举）", col.Type),
			}); derr != nil {
				continue // 单条失败不阻塞
			}
			created++
		}
	}
	s.audit.Log(userID, "枚举", "数据源发现",
		fmt.Sprintf("项目 %d 数据源 %s 枚举：库 %d / 表 %d / 转台账草稿 %d 条",
			projectID, appSystem, len(resp.Databases), len(resp.Tables), created), "成功", ip)
	return map[string]any{
		"component": req.Component, "app_system": appSystem,
		"databases": resp.Databases, "tables": len(resp.Tables),
		"draft_rows": created,
	}, nil
}

// ComplianceService 合规映射服务（WP-第七轮 C-7）。
type ComplianceService struct {
	audit      *AuditService
	techChecks *TechCheckService
	rulesDirFn func() string
}

// SetTechChecks 注入技术核查服务（verdict 聚合数据源）。
func (s *ComplianceService) SetTechChecks(t *TechCheckService) { s.techChecks = t }

// SetRulesDirFn 注入规则目录。
func (s *ComplianceService) SetRulesDirFn(fn func() string) { s.rulesDirFn = fn }

func (s *ComplianceService) rulesDir() string {
	if s.rulesDirFn != nil {
		return s.rulesDirFn()
	}
	if v := os.Getenv("DSRA_RULES_DIR"); v != "" {
		return v
	}
	return "rules"
}

// Load 映射表加载。
func (s *ComplianceService) Load() (*compliance.ComplianceMapping, error) {
	return compliance.Load(s.rulesDir())
}

// MapForItem 单评估项映射（返回命中与否由调用方判断）。
func (s *ComplianceService) MapForItem(itemCode string) (*compliance.ComplianceHit, bool, error) {
	m, err := s.Load()
	if err != nil {
		return nil, false, err
	}
	hit, ok := m.MapForItem(itemCode)
	return hit, ok, nil
}

// Report 合规映射视图（verdictByItem 从技术核查结果聚合）。
func (s *ComplianceService) Report(userID, projectID int64, ip string) ([]compliance.ComplianceReportRow, error) {
	m, err := s.Load()
	if err != nil {
		return nil, err
	}
	// 从技术核查结果聚合 verdict（item_code 维度）
	verdicts := map[string]string{}
	rows, err := s.techCheckRows(projectID)
	if err != nil {
		return nil, err
	}
	for _, tc := range rows {
		var findings []struct {
			RuleID   string `json:"rule_id"`
			ItemCode string `json:"item_code"`
			Verdict  string `json:"verdict"`
		}
		if json.Unmarshal([]byte(tc.Findings), &findings) != nil {
			continue
		}
		for _, f := range findings {
			if f.ItemCode == "" {
				continue
			}
			// 已确认结论优先；否则草稿
			if _, exists := verdicts[f.ItemCode]; !exists || tc.ReviewStatus == "confirmed" {
				verdicts[f.ItemCode] = f.Verdict
			}
		}
	}
	out := compliance.BuildReport(m, verdicts)
	s.audit.Log(userID, "映射", "合规视图",
		fmt.Sprintf("项目 %d 合规映射视图生成：%d 行", projectID, len(out)), "成功", ip)
	return out, nil
}

// techCheckRows 技术核查结果行（供 verdict 聚合）。
func (s *ComplianceService) techCheckRows(projectID int64) ([]models.TechCheckResult, error) {
	return s.techChecks.List(projectID)
}
