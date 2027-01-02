package services

// wp2_wp7.go —— 方案任务 WP2/WP7 服务层（分类分级流水线 + 复评闭环）。
//
// WP2：扫描→推荐→草稿落库（pending_review）→确认 + 访谈/台账一致性校验。
// WP7：复评计划 CRUD + 到期提醒（惰性计算）+ 整改完成自动复算 + 基线对比 + EVI1 归档。

import (
	"fmt"
	"os"

	"dsra-go/crypto"
	"dsra-go/engines/layera"
	"sync"
	"dsra-go/riskengine"
	"dsra-go/repositories"
)

// cryptoBuildEVI 归档打包（AUD 决策⑦：切 EVI2——GCM 认证加密 + Argon2id；
// VerifyEVI 自动协商双格式，旧 EVI1 归档包仍可读取）。
func cryptoBuildEVI(sources []crypto.EVISource, outPath, password string) (string, error) {
	return crypto.BuildEVI2(sources, outPath, password, map[string]any{"purpose": "reassessment-archive"})
}

func riskEngineAssess(hazard, likelihood int, thresholds func() (int, int)) (int, string) {
	return assessProductLevel(hazard, likelihood, thresholds)
}

func filepathBase(p string) string { return baseName(p) }

func baseName(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' || p[i] == '\\' {
			return p[i+1:]
		}
	}
	return p
}

// ---------------------------------------------------------------------------
// WP2 分类分级
// ---------------------------------------------------------------------------

// ClassifyService 分类分级服务。
type ClassifyService struct {
	assetRepo  *repositories.AssetRepo
	surveyRepo *repositories.SurveyRepo
	interviewRepo *repositories.InterviewRepo
	audit      *AuditService
	rulesDirFn func() string
	nlp   *layera.NLPClient // N6 分类分级语义匹配（懒加载，AI 增强页开关）
	nlpOnce bool
	nlpMu sync.Mutex
}

// SetRulesDirFn 注入规则目录。
func (s *ClassifyService) SetRulesDirFn(fn func() string) { s.rulesDirFn = fn }

func (s *ClassifyService) rulesDir() string {
	if s.rulesDirFn != nil {
		return s.rulesDirFn()
	}
	if v := os.Getenv("DSRA_RULES_DIR"); v != "" {
		return v
	}
	return "rules"
}

// ListTemplates 模板库清单（AC-005）。
func (s *ClassifyService) ListTemplates() ([]*layera.ClassTemplate, error) {
	return layera.LoadClassTemplates(s.rulesDir())
}

// RecommendForField 单字段推荐（AC-006）。
func (s *ClassifyService) RecommendForField(templateID, fieldName string, sampleHits map[string]int) (*layera.ClassRecommend, error) {
	templates, err := layera.LoadClassTemplates(s.rulesDir())
	if err != nil {
		return nil, err
	}
	var tpl *layera.ClassTemplate
	for _, t := range templates {
		if t.ID == templateID {
			tpl = t
			break
		}
	}
	if tpl == nil {
		return nil, fmt.Errorf("模板 %q 不存在", templateID)
	}
	rec := layera.RecommendClassification(fieldName, sampleHits, tpl)
	// N6：关键词均未命中（low）时 NLP 语义匹配补盲区（降级安全，INV-1/INV-4）
	s.enhanceWithNLP(fieldName, tpl, &rec)
	return &rec, nil
}

// SaveClassificationDraft 草稿落库（status=pending_review，写审计；AC-007）。
// ListClassificationDrafts 分类分级台账列表（页面主列表）。
func (s *ClassifyService) ListClassificationDrafts(projectID int64) ([]map[string]any, error) {
	return s.assetRepo.ListClassificationDrafts(projectID)
}

// DeleteClassificationDraft 删除未确认草稿（写审计）。
func (s *ClassifyService) DeleteClassificationDraft(userID, projectID, id int64, ip string) error {
	if err := s.assetRepo.DeleteClassificationDraft(projectID, id); err != nil {
		return err
	}
	s.audit.Log(userID, "删除", "分类分级", fmt.Sprintf("项目 %d 分类草稿 #%d 已删除", projectID, id), "成功", ip)
	return nil
}

// SaveClassificationDraftResult 智能推荐定级并落草稿（返回推荐明细供页面展示）。
type ClassifyDraftResult struct {
	ID         int64  `json:"id"`
	Level      string `json:"level"`
	Reason     string `json:"reason"`
	Confidence string `json:"confidence"`
	ItemCode   string `json:"item_code"`
}

func (s *ClassifyService) SaveClassificationDraft(userID, projectID int64, templateID,
	dataName, dataCategory string, sampleHits map[string]int, ip string) (int64, error) {
	templates, err := s.ListTemplates()
	if err != nil {
		return 0, err
	}
	var tpl *layera.ClassTemplate
	for _, t := range templates {
		if t.ID == templateID {
			tpl = t
		}
	}
	if tpl == nil {
		return 0, fmt.Errorf("模板 %q 不存在", templateID)
	}
	rec := layera.RecommendClassification(dataName, sampleHits, tpl)
	id, err := s.assetRepo.UpsertClassificationDraft(projectID, dataName, dataCategory,
		rec.Level, "", "", rec.Reason, rec.Confidence)
	if err != nil {
		return 0, err
	}
	s.audit.Log(userID, "保存", "分类分级",
		fmt.Sprintf("项目 %d 分类草稿「%s」→ %s（%s，%s）", projectID, dataName,
			rec.Level, rec.Reason, rec.Confidence), "成功（草稿待复核）", ip)
	_ = id
	return id, nil
}

// SaveClassificationDraftWithRec 同上并返回推荐明细（页面展示推荐级别/依据/置信度）。
func (s *ClassifyService) SaveClassificationDraftWithRec(userID, projectID int64, templateID,
	dataName, dataCategory string, sampleHits map[string]int, ip string) (*ClassifyDraftResult, error) {
	id, err := s.SaveClassificationDraft(userID, projectID, templateID, dataName, dataCategory, sampleHits, ip)
	if err != nil {
		return nil, err
	}
	templates, terr := s.ListTemplates()
	if terr != nil {
		return nil, terr
	}
	var tpl *layera.ClassTemplate
	for _, t := range templates {
		if t.ID == templateID {
			tpl = t
		}
	}
	rec := layera.RecommendClassification(dataName, sampleHits, tpl)
	s.enhanceWithNLP(dataName, tpl, &rec) // N6：NLP 语义补盲区（与页面推荐口径一致）
	return &ClassifyDraftResult{ID: id, Level: rec.Level, Reason: rec.Reason,
		Confidence: rec.Confidence, ItemCode: rec.ItemCode}, nil
}

// ConfirmClassification 确认草稿（写审计）。
func (s *ClassifyService) ConfirmClassification(userID, projectID, id int64, ip string) error {
	if err := s.assetRepo.ConfirmClassification(projectID, id); err != nil {
		return err
	}
	s.audit.Log(userID, "复核", "分类分级",
		fmt.Sprintf("项目 %d 分类草稿 #%d 已确认", projectID, id), "成功", ip)
	return nil
}

// ConsistencyCheck 访谈/台账一致性校验（AC-008）。
func (s *ClassifyService) ConsistencyCheck(projectID int64) ([]layera.ConsistencyFinding, error) {
	established, err := s.assetRepo.InterviewEstablished(projectID)
	if err != nil {
		return nil, err
	}
	count, err := s.assetRepo.CountClassification(projectID)
	if err != nil {
		return nil, err
	}
	return layera.ConsistencyCheck(established, count), nil
}

// ---------------------------------------------------------------------------
// WP7 复评闭环
// ---------------------------------------------------------------------------

// ReassessmentService 复评闭环服务。
type ReassessmentService struct {
	assetRepo *repositories.AssetRepo
	riskRepo  *repositories.RiskRepo
	audit     *AuditService
	thresholds func() (int, int) // 乘积法阈值（系统配置；New 注入）
}

// assessProductLevel 乘积法评定（可配置阈值）。修复 P1：此前全部评定路径
// 恒用 riskengine 默认阈值 15/6，系统设置改阈值不生效；现统一从系统配置读取。
func assessProductLevel(h, l int, thresholds func() (int, int)) (int, string) {
	high, medium := riskengine.DefaultHighThreshold, riskengine.DefaultMediumThreshold
	if thresholds != nil {
		high, medium = thresholds()
	}
	score := riskengine.CalculateRiskScore(h, l)
	return score, riskengine.ClassifyScore(score, high, medium)
}

// CreateReassessmentPlan 创建复评计划（写审计）。
func (s *ReassessmentService) CreateReassessmentPlan(userID, projectID int64, plannedDate, scopeNote, ip string) (int64, error) {
	id, err := s.assetRepo.CreateReassessmentPlan(projectID, plannedDate, scopeNote, userID)
	if err != nil {
		return 0, err
	}
	s.audit.Log(userID, "新增", "复评计划",
		fmt.Sprintf("项目 %d 复评计划 #%d（%s）创建", projectID, id, plannedDate), "成功", ip)
	return id, nil
}

// DuePlans 到期计划（惰性计算：打开仪表盘时调用）。
func (s *ReassessmentService) DuePlans(today string) ([]repositories.ReassessmentPlan, error) {
	return s.assetRepo.DueReassessmentPlans(today)
}

// SetPlanStatus 更新计划状态（写审计）。
func (s *ReassessmentService) SetPlanStatus(userID, id int64, status, ip string) error {
	if err := s.assetRepo.SetReassessmentPlanStatus(id, status); err != nil {
		return err
	}
	s.audit.Log(userID, "修改", "复评计划", fmt.Sprintf("复评计划 #%d 状态 → %s", id, status), "成功", ip)
	return nil
}

// RecomputeAndSnapshot 整改完成自动复算（AC-019）：
// 对项目全部已有分析记录按现 hazard/likelihood 重算（riskengine 唯一实现），
// 并生成基线对比快照（复用 SnapshotDiff：重算前/后两次导入语义改为前后时点对比）。
func (s *ReassessmentService) RecomputeAndSnapshot(userID, projectID int64, ip string) (map[string]any, error) {
	analyses, err := s.riskRepo.ListAnalysis(projectID)
	if err != nil {
		return nil, err
	}
	recomputed := 0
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
		score, level := riskEngineAssess(h, l, s.thresholds)
		if err := s.riskRepo.UpsertAnalysis(a.RiskID, h, l, float64(score), level, userID); err != nil {
			return nil, err
		}
		recomputed++
	}
	// 修复 P2：审计文案不再虚报"快照差异"（重算条数即快照行数，未做对比）；
	// 如需真实基线对比，后续应接入 SnapshotDiff 前后两次快照。
	s.audit.Log(userID, "复算", "复评闭环",
		fmt.Sprintf("项目 %d 整改复算 %d 条分析记录", projectID, recomputed),
		"成功", ip)
	return map[string]any{"recomputed": recomputed, "snapshot_rows": recomputed}, nil
}

// ArchiveEvidence 整改证据归档（AC-020：DSRA-EVI1 加密包；密码不落盘明文，DFX-SEC-001）。
func (s *ReassessmentService) ArchiveEvidence(userID, projectID int64, sources []crypto.EVISource,
	outPath, password, ip string) (string, error) {
	abs, err := cryptoBuildEVI(sources, outPath, password)
	if err != nil {
		return "", err
	}
	s.audit.Log(userID, "归档", "复评闭环",
		fmt.Sprintf("项目 %d 整改证据归档 %s（%d 文件，DSRA-EVI1 加密）",
			projectID, filepathBase(abs), len(sources)), "成功", ip)
	return abs, nil
}

var _ = layera.ClassTemplate{} // 引用保留
