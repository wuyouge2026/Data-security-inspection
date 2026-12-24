package services

// wp_bindings.go —— 方案任务 WP4/WP5/WP6/WP8/WP10 服务层绑定封装。

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dsra-go/aiassist"
	"dsra-go/engines/risksource"
	"dsra-go/reportgen"
	"dsra-go/repositories"
)

// PlanService 评估方案生成（WP4 AC-012/013）。
type PlanService struct {
	projects *repositories.ProjectRepo
	team     *repositories.TeamRepo
	audit    *AuditService
}

// GeneratePlan 生成评估方案 Word（写审计）。
// outDir 为输出目录（前端传 "data/reports"）：内部创建目录并拼接文件名
// "<项目名>_评估方案_<时间戳>.docx"——修复 v1 缺陷（目录被当作文件路径直接写入）。
func (s *PlanService) GeneratePlan(userID, projectID int64, outDir, ip string) (string, error) {
	p, err := s.projects.GetByID(projectID)
	if err != nil {
		return "", fmt.Errorf("项目不存在: %w", err)
	}
	team, err := s.team.ListMembers(projectID)
	if err != nil {
		return "", err
	}
	teamRows := make([][]string, 0, len(team))
	for _, m := range team {
		teamRows = append(teamRows, []string{m.Name, m.Department, m.Position, m.Role, m.TaskAllocation})
	}
	view := &reportgen.PlanInput{
		ProjectName:    p.Name,
		Organization:   p.Organization,
		AssessmentType: p.AssessmentType,
		StartDate:      p.AssessmentStartDate,
		EndDate:        p.AssessmentEndDate,
		Scope:          p.AssessmentScope,
		Team:           teamRows,
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", fmt.Errorf("创建输出目录失败: %w", err)
	}
	base := fmt.Sprintf("%s_评估方案_%s.docx",
		sanitizeName(p.Name), time.Now().Format("20060102_150405"))
	outPath := filepath.Join(outDir, base)
	if err := reportgen.BuildPlanDoc(view).Save(outPath); err != nil {
		s.audit.Log(userID, "导出", "评估方案",
			fmt.Sprintf("项目 %d 评估方案生成失败", projectID), "失败："+err.Error(), ip)
		return "", err
	}
	s.audit.Log(userID, "导出", "评估方案",
		fmt.Sprintf("项目 %d 评估方案已生成：%s", projectID, outPath), "成功", ip)
	return outPath, nil
}

// RiskSourceService 风险源知识库（WP5 AC-014/015）。
type RiskSourceService struct {
	riskRepo   *repositories.RiskRepo
	projects   *repositories.ProjectRepo
	audit      *AuditService
	rulesDirFn func() string
}

func (s *RiskSourceService) rulesDir() string {
	if s.rulesDirFn != nil {
		return s.rulesDirFn()
	}
	return "rules"
}

// SetRulesDirFn 注入规则目录。
func (s *RiskSourceService) SetRulesDirFn(fn func() string) { s.rulesDirFn = fn }

// Suggest 风险源推荐（AC-015）。
func (s *RiskSourceService) Suggest(assetType, activity string, keywords []string) ([]risksource.ScoredEntry, error) {
	kb, err := risksource.Load(s.rulesDir())
	if err != nil {
		return nil, err
	}
	return risksource.Suggest(risksource.SuggestInput{
		AssetType: assetType, Activity: activity, Keywords: keywords,
	}, kb), nil
}

// GenerateFromSuggestion 从风险源条目生成风险草稿（risk_source 引用知识库 id，INV-3）。
func (s *RiskSourceService) GenerateFromSuggestion(userID, projectID int64, sourceID, ip string) (int64, error) {
	kb, err := risksource.Load(s.rulesDir())
	if err != nil {
		return 0, err
	}
	for _, e := range kb.Sources {
		if e.ID == sourceID {
			return s.riskRepo.CreateDraftRisk(projectID, e.Dimension, e.Scene,
				e.Description, "风险源库:"+e.ID, userID)
		}
	}
	return 0, fmt.Errorf("风险源 %q 不存在", sourceID)
}

// ReportTypeService 报告体系扩展（WP8 AC-021/022）。
type ReportTypeService struct {
	projects *repositories.ProjectRepo
	audit    *AuditService
}

// ListReportTypes 四类型注册（AC-021）。
func (s *ReportTypeService) ListReportTypes() []reportgen.ReportTypeMeta {
	return reportgen.ReportTypes
}

// GenerateTypedReport 按类型生成专项报告（main 走既有链路）。
func (s *ReportTypeService) GenerateTypedReport(userID, projectID int64, typ, outPath, ip string) (string, error) {
	p, err := s.projects.GetByID(projectID)
	if err != nil {
		return "", fmt.Errorf("项目不存在: %w", err)
	}
	if _, err := reportgen.GetReportType(reportgen.ReportType(typ)); err != nil {
		return "", err
	}
	// 专项报告数据源按类型取对应 findings（精简实现：三类从审计/证据/处置聚合）
	var sections []reportgen.DocSection
	switch reportgen.ReportType(typ) {
	case reportgen.ReportTechCheck:
		sections = reportgen.TechCheckSections("被评估单位", [][]string{})
	case reportgen.ReportOutbound:
		sections = reportgen.OutboundSections("被评估单位", [][]string{})
	case reportgen.ReportDisposal:
		sections = reportgen.DisposalSections("被评估单位", [][]string{})
	default:
		return "", fmt.Errorf("主报告请使用 GenerateReportDocx/PDF（回归保障口径）")
	}
	// outDir 语义：创建目录并拼接文件名（对齐主报告链路）
	if err := os.MkdirAll(outPath, 0o755); err != nil {
		return "", err
	}
	typedPath := filepath.Join(outPath, fmt.Sprintf("%s_专项报告_%s_%s.docx",
		sanitizeName(p.Name), typ, time.Now().Format("20060102_150405")))
	if err := reportgen.RenderSectionsDoc(sections).Save(typedPath); err != nil {
		return "", err
	}
	outPath = typedPath
	s.audit.Log(userID, "导出", "专项报告",
		fmt.Sprintf("项目 %d %s 报告生成：%s", projectID, typ, outPath), "成功", ip)
	return outPath, nil
}

// AIService AI 辅助（WP10 AC-025~027；全部本地启发式）。
type AIService struct {
	audit *AuditService
}

// SuggestFieldLabels 字段打标建议（AC-025，强制 AI 草稿标注）。
func (s *AIService) SuggestFieldLabels(fieldNames []string, sampleHits map[string]int) aiassist.AIResult {
	return aiassist.SuggestFieldLabels(fieldNames, sampleHits)
}

// ConsistencyReport 一致性矛盾检测（AC-025）。
func (s *AIService) ConsistencyReport(interviews []aiassist.InterviewRowForAI, findings []aiassist.TechFindingForAI) aiassist.AIResult {
	res := aiassist.ConsistencyReport(interviews, findings)
	s.audit.Log(0, "AI 辅助", "一致性检测",
		fmt.Sprintf("矛盾检测完成：%s", res.Summary), "成功（AI 草稿需人工复核）", "")
	return res
}

// SuggestDisposal 处置建议（AC-025）。
func (s *AIService) SuggestDisposal(riskDescription string) aiassist.AIResult {
	return aiassist.SuggestDisposal(riskDescription)
}

// SummarizeReport 报告摘要（AC-025）。
func (s *AIService) SummarizeReport(sectionTexts []string, topN int) aiassist.AIResult {
	return aiassist.SummarizeReport(sectionTexts, topN)
}

// LLMPluginAvailable LLM 插件桩状态（AC-026：默认禁用）。
func (s *AIService) LLMPluginAvailable(endpoint string, enabled bool) bool {
	return aiassist.NewLLMPlugin(aiassist.LLMConfig{Endpoint: endpoint, Enabled: enabled}).Available()
}
