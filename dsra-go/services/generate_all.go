package services

// generate_all.go —— 风险识别统一输入（扩展：管理访谈/文档查验/安全核查 三源）。
//
// GB/T 45577 风险识别输入源口径（用户确认）：管理访谈、文档查验、安全核查的结果
// 均可作为风险识别输入。Go 版对应三类证据源：
//
//	管理访谈  → interview_results（不符合/部分符合）——已有 GenerateFromInterview
//	文档查验  → tech_check_results（层次A 文件取证，review_status=confirmed）
//	安全核查  → evidence_findings（层次B/深度工具链/证据导入，confirmed）
//
// 统一入口 GenerateFromAllSources：三源候选 → 维度映射 → 幂等去重（risk_source
// 标识精确匹配）→ 草稿入库（INV-2 须复核）。保留 GenerateFromInterview 兼容。

import (
	"encoding/json"
	"fmt"
	"strings"

	"dsra-go/models"
	"dsra-go/repositories"
)

// 维度映射：技术核查类型 → 四维度。
func techCheckTypeToDimension(checkType string) string {
	ct := strings.ToLower(checkType)
	switch {
	case strings.Contains(ct, "account"):
		return "数据安全管理"
	case strings.Contains(ct, "sensitive"):
		return "数据安全技术"
	case strings.Contains(ct, "cert") || strings.Contains(ct, "tls"):
		return "数据安全技术"
	case strings.Contains(ct, "audit"):
		return "数据安全技术"
	default:
		// baseline/config/log 等默认归技术维度
		return "数据安全技术"
	}
}

// 维度映射：证据发现 category → 四维度。
func evidenceCategoryToDimension(category string) string {
	switch strings.ToLower(category) {
	case "sensitive_storage", "weak_password", "threat_detect", "config_baseline":
		return "数据安全技术"
	case "outbound_transfer", "api_inventory":
		return "数据处理活动"
	case "asset":
		return "数据处理活动"
	default:
		return "数据安全技术"
	}
}

// sourceTag 统一源标识（幂等去重键，写入 risks.risk_source）。
func sourceTag(kind string, id int64, sub string) string {
	tag := fmt.Sprintf("%s:%d", kind, id)
	if sub != "" {
		tag += ":" + sub
	}
	return tag
}

// GenerateFromAllSources 统一从三类评估证据源生成风险草稿（写审计）。
// 幂等：每条候选以源标识（source_tag）写入 risks.risk_source，已存在则跳过。
func (s *RiskService) GenerateFromAllSources(userID, projectID int64, ip string) (map[string]any, error) {
	stats := map[string]int{
		"interview": 0, "tech_check": 0, "evidence": 0, "skipped": 0,
	}

	// ---- 源1：管理访谈（复用既有逻辑）----
	interviewInserted, interviewSkipped, err := s.GenerateFromInterview(userID, projectID, ip)
	if err != nil {
		return nil, fmt.Errorf("管理访谈源失败: %w", err)
	}
	stats["interview"] = interviewInserted
	stats["skipped"] += interviewSkipped

	// ---- 源2：文档查验（层次A 技术核查 confirmed findings）----
	techRows, err := s.repo.ListConfirmedTechFindings(projectID)
	if err != nil {
		return nil, err
	}
	for _, tf := range techRows {
		tag := sourceTag("tech", tf.ID, tf.Sub)
		exists, derr := s.repo.ExistsByRiskSource(tag)
		if derr != nil {
			return nil, derr
		}
		if exists {
			stats["skipped"]++
			continue
		}
		dimension := techCheckTypeToDimension(tf.CheckType)
		category := "技术核查-" + tf.CheckType
		desc := tf.Name
		if desc == "" {
			desc = tf.Summary // 文件取证 findings 无 rule_name 时回退 summary
		}
		r := &models.Risk{
			ProjectID:       projectID,
			RiskDimension:   dimension,
			RiskCategory:    category,
			RiskDescription: truncateGen(desc, 180),
			RiskSource:      "技术核查发现 " + tag,
			CreatedBy:       userID, // FK users(id)：不设则插入失败
		}
		if _, cerr := s.repo.CreateRisk(r); cerr != nil {
			return nil, cerr
		}
		stats["tech_check"]++
	}

	// ---- 源3：安全核查（evidence_findings 补漏）----
	// 说明：复核确认（ReviewFinding confirmed，verdict fail/partial/error）时已自动生成
	// 风险并 LinkRisk；此处仅补漏存量数据（risk_id 为空 + 未生成过），幂等由
	// risk_id IS NULL 过滤 + ExistsByRiskSource 双保险保证。资产发现类（asset）不生成。
	evRows, err := s.repo.ListConfirmedEvidenceFindings(projectID)
	if err != nil {
		return nil, err
	}
	for _, f := range evRows { // f: repositories.FindingRow（已过滤：confirmed+未生成+fail/partial/error+非 asset）
		tag := sourceTag("ev", f.ID, "")
		exists, derr := s.repo.ExistsByRiskSource(tag)
		if derr != nil {
			return nil, derr
		}
		if exists {
			stats["skipped"]++
			continue
		}
		dimension := evidenceCategoryToDimension(f.Category)
		r := &models.Risk{
			ProjectID:       projectID,
			RiskDimension:   dimension,
			RiskCategory:    strings.ToUpper(f.Category),
			RiskDescription: truncateGen(f.SummaryText, 200),
			RiskSource:      "安全核查发现 " + tag,
			AffectedAssets:  f.TargetJSON,
			CurrentMeasures: f.SeverityHint, // 初值：严重度提示（供评估员参考，可修改）
			CreatedBy:       userID,
		}
		riskID, cerr := s.repo.CreateRisk(r)
		if cerr != nil {
			return nil, cerr
		}
		if lerr := s.evidenceRepo.LinkRisk(f.ID, riskID); lerr != nil {
			return nil, lerr
		}
		stats["evidence"]++
	}

	s.audit.Log(userID, "生成", "风险识别",
		fmt.Sprintf("项目 %d 三源风险生成：访谈 %d / 技术核查 %d / 安全核查 %d（跳过已存在 %d）",
			projectID, stats["interview"], stats["tech_check"], stats["evidence"], stats["skipped"]),
		"成功（草稿待复核）", ip)
	return map[string]any{
		"interview": stats["interview"], "tech_check": stats["tech_check"],
		"evidence": stats["evidence"], "skipped": stats["skipped"],
	}, nil
}

func truncateGen(s string, n int) string {
	runes := []rune(s)
	if len(runes) > n {
		return string(runes[:n]) + "…"
	}
	return s
}

// techFindingRow 文档查验候选行（repositories 扫描结果）。
type techFindingRow = repositories.TechFindingRow

var _ = json.Marshal
var _ = repositories.NewRiskRepo
