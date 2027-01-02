package services

// asset_score.go —— 成熟 DSPM 口径的资产级风险聚合评分（第七轮差距 C-6）：
// 按资产（应用系统）聚合四维度加权：敏感数据(0.30) × 风险等级(0.30) ×
// 技术核查失败(0.20) × 暴露面(0.20)，输出 0-100 可解释评分与扣分明细。

import (
	"fmt"
	"sort"
	"strings"

	"dsra-go/repositories"
)

// AssetScoreService 资产评分服务。
type AssetScoreService struct {
	assets    *repositories.AssetRepo
	survey    *repositories.SurveyRepo
	risks     *repositories.RiskRepo
	analysis  *repositories.RiskRepo
	evidence  *repositories.EvidenceImportRepo
	audit     *AuditService
}

// AssetRiskScore 单资产评分。
type AssetRiskScore struct {
	AppSystem   string          `json:"app_system"`
	Score       int             `json:"score"`       // 0-100，越高越危险
	Level       string          `json:"level"`       // 严重/高/中/低
	Dimensions  map[string]int  `json:"dimensions"`  // 各维度 0-100 分量
	Detail      []string        `json:"detail,omitempty"`
}

// dimensionScore 计算各维度 0-100 分量（可解释口径）：
// 敏感数据：台账中该资产的分类级别映射（核心100/重要70/一般30/无0）；
// 风险等级：该资产相关风险条目最高标准等级映射（重大100/高80/中60/低40/轻微20/无0）；
// 技术核查：该资产相关 fail 发现数映射（min(100, fails*15)）；
// 暴露面：该资产相关 layerb/webvuln 公网暴露发现数映射（min(100, n*10)）。
func assetDimensionScores(sensitiveLevel string, riskLevelMax string, failCount int, exposureCount int) map[string]int {
	// 决策③：C4 > C3 > C2 > C1（C1 最低），与 rankLevel 序一致。
	sensMap := map[string]int{"核心数据": 100, "C4": 100, "重要数据": 70, "C3": 70, "一般数据": 30, "C2": 30, "C1": 10}
	// AUD-P1-09：风险分析入库等级为英文（riskengine ClassifyScore：high/medium/low），
	// 词表补英文键，消除“已分析风险恒 0 分、未分析反而得分”的方向颠倒。
	riskMap := map[string]int{
		"重大": 100, "高": 80, "中": 60, "低": 40, "轻微": 20,
		"high": 80, "medium": 60, "low": 40,
	}
	sens := sensMap[sensitiveLevel]
	if sens == 0 {
		sens = 0
	}
	risk := 0
	if v, ok := riskMap[riskLevelMax]; ok {
		risk = v
	}
	tech := failCount * 15
	if tech > 100 {
		tech = 100
	}
	exposure := exposureCount * 10
	if exposure > 100 {
		exposure = 100
	}
	return map[string]int{"sensitive": sens, "risk": risk, "tech_check": tech, "exposure": exposure}
}

// aggregateScore 加权聚合（权重可解释：0.30/0.30/0.20/0.20）。
func aggregateScore(d map[string]int) int {
	score := int(float64(d["sensitive"])*0.30 + float64(d["risk"])*0.30 +
		float64(d["tech_check"])*0.20 + float64(d["exposure"])*0.20)
	if score > 100 {
		score = 100
	}
	return score
}

// levelOf 评分分档。
func levelOf(score int) string {
	switch {
	case score >= 80:
		return "严重"
	case score >= 60:
		return "高"
	case score >= 40:
		return "中"
	case score >= 20:
		return "低"
	default:
		return "轻微"
	}
}

// GetAssetRiskScores 资产风险评分聚合（写审计）。
func (s *AssetScoreService) GetAssetRiskScores(userID, projectID int64, ip string) ([]AssetRiskScore, error) {
	// 1) 资产清单（structured 台账的 app_system 维度）
	rows, err := s.assets.ListAssetRows(projectID, "structured")
	if err != nil {
		return nil, err
	}
	appSet := map[string]bool{}
	for _, r := range rows {
		if v, ok := r["app_system"].(string); ok && strings.TrimSpace(v) != "" {
			appSet[v] = true
		}
	}

	// 2) 敏感级别映射（三级来源取最高）：
	//    a) structured 台账 field_description 级别标记（访谈录入口径）
	//    b) data_classification 台账（data_name 含资产名 → 该资产级别；否则台账最高级别 fallback）
	clsByApp := map[string]string{}
	for _, r := range rows {
		app := str(r["app_system"])
		fd := str(r["field_description"])
		for _, kw := range []string{"核心", "重要"} {
			if strings.Contains(fd, kw) && rankLevel(kw+"数据") > rankLevel(clsByApp[app]) {
				clsByApp[app] = kw + "数据"
			}
		}
	}
	clsAll, _ := s.survey.ListDataClassification(projectID)
	maxLevel := ""
	for _, c := range clsAll {
		if rankLevel(c.DataLevel) > rankLevel(maxLevel) {
			maxLevel = c.DataLevel
		}
		for app := range appSet {
			if strings.Contains(c.DataName, app) || strings.Contains(app, c.DataName) {
				if rankLevel(c.DataLevel) > rankLevel(clsByApp[app]) {
					clsByApp[app] = c.DataLevel
				}
			}
		}
	}
	for app := range appSet {
		if clsByApp[app] == "" && maxLevel != "" {
			clsByApp[app] = maxLevel // fallback：项目台账最高级别
		}
	}

	// 3) 风险条目（description/affected_assets 含资产名 → 维度映射）
	// AUD-P2：查询失败不再静默输出“全 0 分”评分——上抛并审计降级。
	risks, err := s.risks.ListRisks(projectID, "")
	if err != nil {
		s.audit.Log(userID, "评分", "资产风险聚合",
			fmt.Sprintf("项目 %d 风险清单读取失败：%v", projectID, err), "失败", ip)
		return nil, fmt.Errorf("读取风险清单失败: %w", err)
	}
	analysis, err := s.analysis.ListAnalysis(projectID)
	if err != nil {
		s.audit.Log(userID, "评分", "资产风险聚合",
			fmt.Sprintf("项目 %d 评定数据读取失败：%v", projectID, err), "失败", ip)
		return nil, fmt.Errorf("读取评定数据失败: %w", err)
	}
	analysisByRisk := map[int64]*analysisRow{}
	for _, a := range analysis {
		analysisByRisk[a.RiskID] = &analysisRow{level: a.RiskLevel, hazard: a.HazardLevel, likelihood: a.Likelihood}
	}
	riskLevelByApp := map[string]string{}
	for _, r := range risks {
		name := str(r.RiskDescription)
		affected := str(r.AffectedAssets)
		for app := range appSet {
			if strings.Contains(name, app) || strings.Contains(affected, app) {
				lv := "轻微"
				if a, ok := analysisByRisk[r.ID]; ok {
					lv = a.level
				}
				if rankLevel(lv) > rankLevel(riskLevelByApp[app]) {
					riskLevelByApp[app] = lv
				}
			}
		}
	}

	// 4) 技术核查/暴露面 finding（TargetJSON 含资产名/主机 → 计数）
	failCountByApp := map[string]int{}
	exposureByApp := map[string]int{}
	findings, ferr := s.evidence.ListFindings(projectID, 0, "")
	if ferr != nil {
		s.audit.Log(userID, "评分", "资产风险聚合",
			fmt.Sprintf("项目 %d 发现清单读取失败：%v（暴露/核查维度降级为 0）", projectID, ferr), "降级", ip)
	}
	for _, f := range findings {
		if f.Verdict != "fail" && f.Verdict != "partial" {
			continue
		}
		for app := range appSet {
			if strings.Contains(f.TargetJSON, app) || strings.Contains(f.SummaryText, app) {
				if f.Verdict == "fail" {
					failCountByApp[app]++
				}
				if strings.Contains(f.Category, "sensitive") || strings.Contains(f.RuleID, "ASSET-") {
					exposureByApp[app]++
				}
			}
		}
	}

	// 5) 聚合评分
	var out []AssetRiskScore
	for app := range appSet {
		dims := assetDimensionScores(clsByApp[app], riskLevelByApp[app],
			failCountByApp[app], exposureByApp[app])
		score := aggregateScore(dims)
		out = append(out, AssetRiskScore{
			AppSystem: app, Score: score, Level: levelOf(score),
			Dimensions: dims,
			Detail: []string{fmt.Sprintf("敏感=%s 风险=%s 核查fail=%d 暴露=%d",
				clsByApp[app], riskLevelByApp[app], failCountByApp[app], exposureByApp[app])},
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })

	// 全无资产时给出默认行（前端呈现友好）
	if len(out) == 0 {
		out = append(out, AssetRiskScore{AppSystem: "（无资产台账记录）",
			Score: 0, Level: "轻微", Dimensions: map[string]int{},
			Detail: []string{"先在调研访谈-数据资产调研中录入结构化资产"}})
	}
	s.audit.Log(userID, "评分", "资产风险聚合",
		fmt.Sprintf("项目 %d 资产评分聚合 %d 项（敏感0.30/风险0.30/核查0.20/暴露0.20）",
			projectID, len(out)), "成功", ip)
	return out, nil
}

type analysisRow struct {
	level      string
	hazard     int
	likelihood int
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func rank(level string) int { return rankLevel(level) }

func rankLevel(level string) int {
	// AUD-P1-09：并入英文等级键（low/medium/high 与中文低/中/高同位，保持单调）。
	// 决策③（2027-01-02）：C4 > C3 > C2 > C1（C1 为最低数据级别），且 C1 不再
	// 高于核心数据——修正台账含 C1 行时覆盖已识别核心数据的方向颠倒。
	order := []string{"", "C1", "轻微", "low", "一般数据", "C2", "低", "中", "medium",
		"重要数据", "C3", "高", "high", "核心数据", "C4", "重大"}
	for i, l := range order {
		if level == l {
			return i
		}
	}
	return 0
}
