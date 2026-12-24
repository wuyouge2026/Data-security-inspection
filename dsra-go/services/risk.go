package services

import (
	"fmt"
	"strings"
	"sync"

	"dsra-go/engines/layera"
	"dsra-go/engines/llm"
	"dsra-go/models"
	"dsra-go/repositories"
	"dsra-go/riskengine"
)

// mapStr2 双分支字符串选择（报告素材等处用）。
func mapStr2(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// RiskService 风险识别/分析/处置服务。
type RiskService struct {
	repo  *repositories.RiskRepo
	evidenceRepo *repositories.EvidenceImportRepo // 三源生成：安全核查补漏（LinkRisk）
	thresholds func() (int, int) // 乘积法阈值（系统配置；New 注入，测试直构可为 nil）
	nlp   *layera.NLPClient // 智能评定 sidecar（懒加载，不可用时降级规则）
	nlpOnce bool
	llm   *llm.LLMClient   // LLM 生成类 sidecar（懒加载，未启用/失败降级模板）
	llmOnce bool
	techRepo *repositories.TechCheckRepo // L6 核查发现综述数据源
	nlpMu sync.Mutex
	audit *AuditService
}

// AnalysisOutcome 风险分析计算结果（双口径）。
type AnalysisOutcome struct {
	RiskID        int64  `json:"risk_id"`
	Score         int    `json:"score"`         // 乘积法 1-25（GB/T 45577 附录 D.3，量化参考）
	Level         string `json:"level"`         // high | medium | low（与 Python 版生产库口径一致）
	StandardLevel string `json:"standard_level"` // 重大/高/中/低/轻微（GB/T 45577 9.3 主评价路径）
	HazardName    string `json:"hazard_name"`
	LikelihoodName string `json:"likelihood_name"`
}

// Identify 新增风险识别记录（写审计）。
func (s *RiskService) Identify(userID int64, r *models.Risk, ip string) (int64, error) {
	if r.CreatedBy == 0 {
		r.CreatedBy = userID // 强制归属操作人，避免外键悬空
	}
	id, err := s.repo.CreateRisk(r)
	if err != nil {
		s.audit.Log(userID, "新增", "风险识别",
			fmt.Sprintf("项目 %d 风险「%s」识别失败", r.ProjectID, r.RiskDescription), "失败："+err.Error(), ip)
		return 0, err
	}
	s.audit.Log(userID, "新增", "风险识别",
		fmt.Sprintf("项目 %d [%s] 识别风险「%s」", r.ProjectID, r.RiskDimension, r.RiskDescription), "成功", ip)
	return id, nil
}

// List 列出项目风险。
func (s *RiskService) List(projectID int64, dimension string) ([]*models.Risk, error) {
	return s.repo.ListRisks(projectID, dimension)
}

// Analyze 风险分析：乘积法评分入库（生产库口径）+ 标准定性矩阵即时计算（主评价路径）。
// 自动计算结果仍为草稿，须经评估员确认（写审计）。
func (s *RiskService) Analyze(userID int64, riskID int64, hazard, likelihood int, ip string) (*AnalysisOutcome, error) {
	// 修复 P2：与 AnalyzeBatch 同口径校验（此前越界值原样入库，报告按钳制值
	// 计算但危害/可能性名称 map 越界返回空串，第 7 章出现空单元格且不自洽）
	if hazard < 1 || hazard > 5 || likelihood < 1 || likelihood > 3 {
		return nil, fmt.Errorf("参数越界：危害 1-5 / 可能性 1-3")
	}
	if _, err := s.repo.GetRisk(riskID); err != nil {
		return nil, err
	}
	score, level := assessProductLevel(hazard, likelihood, s.thresholds)
	hName, lName, stdLevel := riskengine.AssessStandard(hazard, likelihood)
	if err := s.repo.UpsertAnalysis(riskID, hazard, likelihood, float64(score), level, userID); err != nil {
		s.audit.Log(userID, "保存", "风险分析",
			fmt.Sprintf("风险 %d 分析保存失败（%d×%d）", riskID, hazard, likelihood), "失败："+err.Error(), ip)
		return nil, err
	}
	out := &AnalysisOutcome{
		RiskID: riskID, Score: score, Level: level, StandardLevel: stdLevel,
		HazardName: hName, LikelihoodName: lName,
	}
	s.audit.Log(userID, "保存", "风险分析",
		fmt.Sprintf("风险 %d 分析：危害 %s × 可能性 %s → 得分 %d / 标准等级 %s",
			riskID, hName, lName, score, stdLevel), "成功（草稿，待人工确认）", ip)
	return out, nil
}

// AnalyzeBatch 按同一组 危害×可能性 批量评定多条风险（用户需求项：选大类
// 评定直接给出该大类每条风险的危害/可能性/得分/等级）。逐条 UPSERT（草稿），
// 写一条汇总审计。空列表返回错误。
func (s *RiskService) AnalyzeBatch(userID int64, riskIDs []int64, hazard, likelihood int, ip string) ([]*AnalysisOutcome, error) {
	if len(riskIDs) == 0 {
		return nil, fmt.Errorf("评定范围不能为空")
	}
	if hazard < 1 || hazard > 5 || likelihood < 1 || likelihood > 3 {
		return nil, fmt.Errorf("参数越界：危害 1-5 / 可能性 1-3")
	}
	score, level := assessProductLevel(hazard, likelihood, s.thresholds)
	hName, lName, stdLevel := riskengine.AssessStandard(hazard, likelihood)
	out := make([]*AnalysisOutcome, 0, len(riskIDs))
	for _, rid := range riskIDs {
		if _, err := s.repo.GetRisk(rid); err != nil {
			return nil, fmt.Errorf("风险 %d 不存在: %w", rid, err)
		}
		if err := s.repo.UpsertAnalysis(rid, hazard, likelihood, float64(score), level, userID); err != nil {
			return nil, err
		}
		out = append(out, &AnalysisOutcome{
			RiskID: rid, Score: score, Level: level, StandardLevel: stdLevel,
			HazardName: hName, LikelihoodName: lName,
		})
	}
	s.audit.Log(userID, "保存", "风险分析",
		fmt.Sprintf("批量评定 %d 条风险：危害 %s × 可能性 %s → 得分 %d / 标准等级 %s（草稿，可逐条修正）",
			len(riskIDs), hName, lName, score, stdLevel), "成功", ip)
	return out, nil
}

// GetAnalysis 查询分析结果。
func (s *RiskService) GetAnalysis(riskID int64) (*models.RiskAnalysis, error) {
	return s.repo.GetAnalysis(riskID)
}

// ListAnalysis 项目分析列表。
func (s *RiskService) ListAnalysis(projectID int64) ([]*models.RiskAnalysis, error) {
	return s.repo.ListAnalysis(projectID)
}

// SaveDisposal 保存处置建议（写审计）。
func (s *RiskService) SaveDisposal(userID int64, d *models.RiskDisposal, ip string) error {
	if d.CompletionStatus == "" {
		d.CompletionStatus = "pending"
	}
	if err := s.repo.UpsertDisposal(d); err != nil {
		s.audit.Log(userID, "保存", "风险处置",
			fmt.Sprintf("风险 %d 处置建议保存失败", d.RiskID), "失败："+err.Error(), ip)
		return err
	}
	s.audit.Log(userID, "保存", "风险处置",
		fmt.Sprintf("风险 %d 处置建议保存（优先级 %s）", d.RiskID, d.Priority), "成功", ip)
	return nil
}

// GetDisposal 查询处置建议。
func (s *RiskService) GetDisposal(riskID int64) (*models.RiskDisposal, error) {
	return s.repo.GetDisposal(riskID)
}

// ---------------------------------------------------------------------------
// 访谈结果自动生成风险（对齐 Python _generate_risks_from_interview）：
// 筛选"不符合/部分符合"候选 → 大项映射四维度（去数字前缀精确匹配，否则"选填"）
// → 三键去重（维度/类别/描述）→ 批量插入 risks（risk_source="调研访谈发现"）。
// ---------------------------------------------------------------------------

// interviewCandidate 访谈候选行（含题库分类）。
type interviewCandidate struct {
	Result           string
	MajorCategory    string
	SubCategory      string
	RiskDescription  string
	Content          string
	AssessmentObject string
}

// GenerateFromInterview 从调研访谈结果批量生成风险（写审计）。
func (s *RiskService) GenerateFromInterview(userID, projectID int64, ip string) (int, int, error) {
	candidates, err := s.repo.ListInterviewCandidates(projectID)
	if err != nil {
		return 0, 0, err
	}
	inserted, skipped := 0, 0
	for _, c := range candidates {
		dimension := mapMajorCategoryToDimension(c.MajorCategory)
		category := c.SubCategory
		if strings.TrimSpace(category) == "" {
			category = "未分类"
		}
		desc := c.RiskDescription
		if strings.TrimSpace(desc) == "" {
			desc = c.Content
		}
		if strings.TrimSpace(desc) == "" {
			desc = "访谈发现风险"
		}
		exists, derr := s.repo.ExistsByNaturalKey(projectID, dimension, category, desc)
		if derr != nil {
			return inserted, skipped, derr
		}
		if exists {
			skipped++
			continue
		}
		r := &models.Risk{
			ProjectID:       projectID,
			RiskDimension:   dimension,
			RiskCategory:    category,
			RiskDescription: desc,
			RiskSource:      "调研访谈发现",
			AffectedAssets:  c.AssessmentObject,
			CreatedBy:       userID, // FK users(id)：不设则插入失败
		}
		if _, err := s.repo.CreateRisk(r); err != nil {
			return inserted, skipped, err
		}
		inserted++
	}
	s.audit.Log(userID, "生成", "风险识别",
		fmt.Sprintf("项目 %d 从调研访谈生成风险：新增 %d（去重跳过 %d）", projectID, inserted, skipped),
		"成功", ip)
	return inserted, skipped, nil
}

// mapMajorCategoryToDimension 大项名 → 风险维度（去数字前缀精确匹配；否则"选填"）。
func mapMajorCategoryToDimension(majorCategory string) string {
	text := strings.TrimSpace(majorCategory)
	if text == "" {
		return "选填"
	}
	if text[0] >= '0' && text[0] <= '9' {
		if idx := strings.Index(text, " "); idx >= 0 {
			text = text[idx+1:]
		}
	}
	mapping := map[string]string{
		"数据安全管理": "数据安全管理",
		"数据处理活动": "数据处理活动",
		"数据安全技术": "数据安全技术",
		"个人信息保护": "个人信息保护",
	}
	if v, ok := mapping[text]; ok {
		return v
	}
	return "选填"
}

// BatchAnalyze 批量分析（对齐 Python _batch_analyze 语义）：
// 对项目已有分析记录按现 hazard/likelihood 重算（可能性钳制 1-3、危害 1-5），
// 未分析的记录跳过并计数（Python 版为表格重算不落库，Go 服务端落库口径等价）。
func (s *RiskService) BatchAnalyze(userID, projectID int64, ip string) (map[string]any, error) {
	analyses, err := s.repo.ListAnalysis(projectID)
	if err != nil {
		return nil, err
	}
	updated := 0
	for _, a := range analyses {
		h := a.HazardLevel
		if h < 1 {
			h = 1
		} else if h > 5 {
			h = 5
		}
		l := a.Likelihood
		if l < 1 {
			l = 1
		} else if l > 3 {
			l = 3
		}
		score, level := assessProductLevel(h, l, s.thresholds)
		if err := s.repo.UpsertAnalysis(a.RiskID, h, l, float64(score), level, userID); err != nil {
			return nil, err
		}
		updated++
	}
	risks, _ := s.repo.ListRisks(projectID, "")
	unanalyzed := len(risks) - updated
	s.audit.Log(userID, "批量分析", "风险分析",
		fmt.Sprintf("项目 %d 批量分析：重算 %d 条（未分析 %d 条跳过）", projectID, updated, unanalyzed),
		"成功", ip)
	return map[string]any{"updated": updated, "unanalyzed": unanalyzed}, nil
}
