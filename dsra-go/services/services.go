// Package services 业务服务层（开发方案 P3）：
// 事务边界、审计埋点统一织入、业务规则与引擎编排。
//
// 架构边界（boundarytest 强制）：services 可引用 repositories/engines/core/crypto，
// 前端只允许经 Wails bindings（app 层）调用本层。
package services

import (
	"database/sql"
	"os"
	"fmt"
	"path/filepath"

	"dsra-go/crypto"
	"dsra-go/repositories"
)

// Services 聚合全部业务服务（单实例，随应用启动构建）。
type Services struct {
	DB *sql.DB

	Auth       *AuthService
	Projects   *ProjectService
	Interviews *InterviewService
	Risks      *RiskService
	Audits     *AuditService
	Evidence   *EvidenceService
		TechChecks *TechCheckService
		Reports    *ReportService
		System     *SystemService
		EvidenceImports *EvidenceImportService
		LayerB     *LayerBScanService
		NVD        *NVDService
		Components *ComponentService
		Bundle     *BundleService
		Depth      *DepthService
		Matrix     *MatrixService
		Stats      *StatsService
		Geoip      *GeoipService
		Policy     *PolicyService
		Batch      *BatchService
		Capture    *CaptureService
		Surveys    *SurveyService
		Assets     *AssetService
		Classify   *ClassifyService
		Reassess   *ReassessmentService
		Plan       *PlanService
		RiskSource *RiskSourceService
		ReportTypeSvc *ReportTypeService
		AI         *AIService
		Sched      *SchedulerService
		Enum       *EnumerationService
		AssetScore *AssetScoreService
		Compliance *ComplianceService
		PrivGraph  *PrivacyGraphService
		Trend      *TrendService
}

// New 构建服务聚合。
func New(db *sql.DB) *Services {
	audit := &AuditService{repo: repositories.NewAuditRepo(db)}
	depthSvc := &DepthService{
		audit:        audit,
		evidenceRepo: repositories.NewEvidenceImportRepo(db),
		projects:     repositories.NewProjectRepo(db),
	}
	policySvc := &PolicyService{audit: audit}
	systemSvc := &SystemService{
		repo:       repositories.NewSystemRepo(db),
		interviews: repositories.NewInterviewRepo(db),
		audit:      audit,
	}
	// 乘积法阈值统一从系统配置读取（修复：评定恒用默认阈值，SetThresholds 不生效）
	thresholdsFn := func() (int, int) {
		th := systemSvc.GetThresholds()
		return th.High, th.Medium
	}
	return &Services{
		DB: db,
		Auth: &AuthService{
			repo: repositories.NewUserRepo(db),
			audit: audit,
		},
		Projects: &ProjectService{
			projects: repositories.NewProjectRepo(db),
			team:     repositories.NewTeamRepo(db),
			audit:    audit,
		},
		Interviews: &InterviewService{
			repo:     repositories.NewInterviewRepo(db),
			projects: repositories.NewProjectRepo(db),
			audit:    audit,
		},
		Risks: &RiskService{
			repo: repositories.NewRiskRepo(db),
			evidenceRepo: repositories.NewEvidenceImportRepo(db),
			techRepo: repositories.NewTechCheckRepo(db),
			audit: audit,
			thresholds: thresholdsFn,
		},
		Audits: audit,
		Evidence: &EvidenceService{
			repo:   repositories.NewEvidenceRepo(db),
			audit:  audit,
			dbPath: "", // 由 Bootstrap 注入
		},
		TechChecks: &TechCheckService{
			repo:     repositories.NewTechCheckRepo(db),
			projects: repositories.NewProjectRepo(db),
			audit:    audit,
		},
		Reports: &ReportService{
			edits: repositories.NewReportEditRepo(db),
			flow:  repositories.NewFlowDiagramRepo(db),
			projects:  repositories.NewProjectRepo(db),
			team:      repositories.NewTeamRepo(db),
			risks:     repositories.NewRiskRepo(db),
			survey:    repositories.NewSurveyRepo(db),
			history:   repositories.NewHistoryRepo(db),
			interviews: repositories.NewInterviewRepo(db),
			techChecks: repositories.NewTechCheckRepo(db),
			evidenceImports: repositories.NewEvidenceImportRepo(db),
			audit:     audit,
		},
		System: systemSvc,
		EvidenceImports: &EvidenceImportService{
			repo:     repositories.NewEvidenceImportRepo(db),
			risks:    repositories.NewRiskRepo(db),
			survey:   repositories.NewSurveyRepo(db),
			projects: repositories.NewProjectRepo(db),
			audit:    audit,
		},
		LayerB: &LayerBScanService{
			whitelist: &WhitelistService{repo: repositories.NewWhitelistRepo(db), audit: audit},
			evidenceRepo: repositories.NewEvidenceImportRepo(db),
			projects:     repositories.NewProjectRepo(db),
			audit:        audit,
		},
		NVD: &NVDService{
			repo:     repositories.NewNVDRepo(db),
			riskRepo: repositories.NewRiskRepo(db),
			audit:    audit,
		},
		Components: &ComponentService{audit: audit, root: "components"},
		Bundle:     &BundleService{audit: audit},
		Depth:      depthSvc,
		Matrix:     &MatrixService{
			repo:  repositories.NewMatrixRepo(db),
			audit: audit,
		},
		Stats:      &StatsService{repo: repositories.NewStatsRepo(db)},
		Geoip:      &GeoipService{audit: audit},
		Policy:     &PolicyService{audit: audit},
		Batch:      &BatchService{audit: audit, depth: depthSvc, policy: policySvc},
		Capture:    &CaptureService{audit: audit, depth: depthSvc},
		Surveys:    &SurveyService{repo: repositories.NewSurveyRepo(db), audit: audit},
		Assets:     &AssetService{repo: repositories.NewAssetRepo(db), audit: audit},
		Classify:   &ClassifyService{assetRepo: repositories.NewAssetRepo(db), surveyRepo: repositories.NewSurveyRepo(db), interviewRepo: repositories.NewInterviewRepo(db), audit: audit},
		Reassess:   &ReassessmentService{assetRepo: repositories.NewAssetRepo(db), riskRepo: repositories.NewRiskRepo(db), audit: audit, thresholds: thresholdsFn},
		Plan:       &PlanService{projects: repositories.NewProjectRepo(db), team: repositories.NewTeamRepo(db), audit: audit},
		RiskSource: &RiskSourceService{riskRepo: repositories.NewRiskRepo(db), projects: repositories.NewProjectRepo(db), audit: audit},
		ReportTypeSvc: &ReportTypeService{projects: repositories.NewProjectRepo(db), audit: audit},
		AI:         &AIService{audit: audit},
		Sched:      &SchedulerService{repo: repositories.NewSchedulerRepo(db), audit: audit},
		Enum:       &EnumerationService{components: &ComponentService{audit: audit, root: "components"}, assetRepo: repositories.NewAssetRepo(db), audit: audit},
		AssetScore: &AssetScoreService{assets: repositories.NewAssetRepo(db), survey: repositories.NewSurveyRepo(db), risks: repositories.NewRiskRepo(db), analysis: repositories.NewRiskRepo(db), evidence: repositories.NewEvidenceImportRepo(db), audit: audit},
		Compliance: &ComplianceService{audit: audit, techChecks: nil},
		PrivGraph:  &PrivacyGraphService{evidence: repositories.NewEvidenceImportRepo(db), assets: repositories.NewAssetRepo(db), audit: audit},
		Trend:      &TrendService{risks: repositories.NewRiskRepo(db), evidence: repositories.NewEvidenceImportRepo(db), audit: audit},
	}
}

// Bootstrap 首次启动初始化：默认管理员 + 题库导入（幂等）。
func (s *Services) Bootstrap(dataDir string) error {
	if err := s.Auth.EnsureBootstrap(); err != nil {
		return fmt.Errorf("bootstrap admin: %w", err)
	}
	if err := s.Interviews.EnsureItemsLoaded(); err != nil {
		return fmt.Errorf("bootstrap interview items: %w", err)
	}
		if dataDir != "" {
			s.Evidence.dbPath = dataDir
			s.System.SetDBPath(filepath.Join(dataDir, "dsra-go.db"))
			s.EvidenceImports.SetDBPath(filepath.Join(dataDir, "dsra-go.db"))
			s.LayerB.SetDBPath(filepath.Join(dataDir, "dsra-go.db"))
			s.Audits.SetAnchorPath(filepath.Join(dataDir, "audit_anchor"))
			// AUD-P2-18：审计链 HMAC 密钥（与证据密钥同等保护；不可用时退回
			// 无键 sha256 兼容模式，可用性优先）。
			if k, kerr := crypto.LoadOrCreateDataKey(filepath.Join(dataDir, "audit_hmac.key")); kerr == nil {
				s.Audits.SetHMACKey(k)
			}
		}
		// 策略模板注入（Depth/LayerB/Policy 共用规则目录解析）
		rulesDirFn := func() string {
			if v := os.Getenv("DSRA_RULES_DIR"); v != "" {
				return v
			}
			return "rules"
		}
		s.Depth.SetRulesDirFn(rulesDirFn)
		s.Depth.SetPolicy(s.Policy)
		s.Policy.SetRulesDirFn(rulesDirFn)
		s.LayerB.SetRulesDirFn(rulesDirFn)
		s.LayerB.SetPolicy(s.Policy)
		s.Classify.SetRulesDirFn(rulesDirFn)
		s.RiskSource.SetRulesDirFn(rulesDirFn)
		s.Compliance.SetRulesDirFn(rulesDirFn)
		s.Compliance.SetTechChecks(s.TechChecks)
		s.Sched.SetDeps(s.TechChecks, s.Classify, s.Depth, rulesDirFn)
		s.Sched.SetBatch(s.Batch)
		s.Sched.SetRulesDirFn(rulesDirFn)
	return nil
}
