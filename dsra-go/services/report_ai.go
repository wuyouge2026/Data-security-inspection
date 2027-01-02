package services

// report_ai.go —— L3/L6 报告 AI 素材生成（M2）：
//
// L3  风险分析章叙述：分析统计（等级分布/维度分布/Top 风险）→ LLM 生成
//     "7 风险分析与评价"章叙述段（总体态势→分布解读→高风险聚焦→处置导向）。
// L6  核查发现综述：技术核查 confirmed + 证据发现 confirmed → LLM 综述段
//     （发现分布、主要问题、共性原因）——报告"评估实施/技术核查"素材。
//
// 均返回文本由前端填入对应章节"补充说明"编辑框，评估员确认后走 UpsertEdit
// 并入报告（INV-2）；LLM 未启用/不可达 → 返回降级提示文本（method=unavailable）。

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"dsra-go/engines/llm"
	"dsra-go/models"
)

// ReportAIText AI 报告素材生成结果。
type ReportAIText struct {
	Kind    string `json:"kind"`    // risk_narrative | findings_summary
	Text    string `json:"text"`
	Method  string `json:"method"`  // llm | unavailable
	Reason  string `json:"reason"`
	Stats   string `json:"stats"`   // 输入统计摘要（评估员核对用）
}

// aiLLMReady LLM 直连可用性（配置开关 + SKIP 环境）。
func aiLLMReady() (apiBase, model, apiKey string, timeoutSec int, ok bool) {
	cfg := LoadAIConfig()
	if !cfg.LLMEnabled {
		return "", "", "", 0, false
	}
	if strings.EqualFold(os.Getenv("DSRA_LLM_SKIP_REAL"), "1") ||
		strings.EqualFold(os.Getenv("DSRA_NLP_SKIP_REAL"), "1") {
		return "", "", "", 0, false
	}
	apiBase, model, apiKey, timeoutSec = cfg.LLMEffectiveFull()
	return apiBase, model, apiKey, timeoutSec, true
}

func aiChat(ctx context.Context, apiBase, model, apiKey string, timeoutSec int, system, prompt string) (string, error) {
	return llm.HTTPChat(ctx, apiBase, model, apiKey, system, prompt, 900, timeoutSec)
}

// GenerateRiskNarrative L3：风险分析章叙述生成（写审计；不改库）。
func (s *RiskService) GenerateRiskNarrative(userID, projectID int64, ip string) (*ReportAIText, error) {
	risks, err := s.repo.ListRisks(projectID, "")
	if err != nil {
		return nil, err
	}
	if len(risks) == 0 {
		return nil, fmt.Errorf("项目暂无已识别风险")
	}
	analyses, err := s.repo.ListAnalysis(projectID)
	if err != nil {
		return nil, err
	}

	// 统计
	amap := map[int64]*models.RiskAnalysis{}
	for _, a := range analyses {
		amap[a.RiskID] = a
	}
	levelCnt := map[string]int{}
	dimCnt := map[string]int{}
	type topRisk struct {
		desc, dim, level, score string
	}
	var tops []topRisk
	for _, r := range risks {
		dimCnt[r.RiskDimension]++
		if a, ok := amap[r.ID]; ok {
			lv := strings.TrimSpace(a.RiskLevel)
			levelCnt[lv]++
			// AUD-P3：高分清单按等级判定（high），与系统可配置阈值口径一致，
			// 不再硬编码分数（阈值变更后口径漂移）。
			if lv == "high" {
				tops = append(tops, topRisk{r.RiskDescription, r.RiskDimension,
					"高", fmt.Sprintf("%.0f", a.RiskScore)})
			}
		}
	}
	// 等级中文统计行
	var statLines []string
	for lv, cn := range map[string]string{"high": "高", "medium": "中", "low": "低"} {
		if c := levelCnt[lv]; c > 0 {
			statLines = append(statLines, fmt.Sprintf("%s %d 条", cn, c))
		}
	}
	sort.Strings(statLines)
	dimLines := ""
	for d, c := range dimCnt {
		dimLines += fmt.Sprintf("%s %d 条、", d, c)
	}
	topLines := ""
	for i, t := range tops {
		if i >= 10 {
			break
		}
		topLines += fmt.Sprintf("- %s（%s/%s，得分 %s）\n", t.desc, t.dim, t.level, t.score)
	}
	stats := fmt.Sprintf("共识别 %d 条；已评定 %d 条；等级分布：%s；维度分布：%s",
		len(risks), len(analyses), strings.Join(statLines, "、"), strings.TrimSuffix(dimLines, "、"))

	out := &ReportAIText{Kind: "risk_narrative", Stats: stats}
	apiBase, model, apiKey, timeoutSec, ok := aiLLMReady()
	if !ok {
		out.Method = "unavailable"
		out.Reason = "LLM 未启用或不可达——请在 AI 增强页开启并测试连接"
		out.Text = "【AI 叙述生成不可用】" + out.Reason + "。统计摘要：" + stats
		s.audit.Log(userID, "生成", "报告素材", "风险分析章叙述生成降级（LLM 未启用）", "降级", ip)
		return out, nil
	}
	prompt := fmt.Sprintf(`请为数据安全风险评估报告的"风险分析与评价"章节撰写叙述性文字（GB/T 45577-2025 口径）。
要求：
1) 结构：总体态势概述 → 等级分布解读 → 高风险（得分≥9）聚焦分析 → 处置导向建议收尾；
2) 400-700 字，专业报告语言，基于下方统计数据与风险清单，不得虚构任何未提供的事实或数字；
3) 不用 Markdown 标题，输出连续段落（3-5 段）。

统计数据：%s
维度分布：%s
高分风险清单（得分≥9）：
%s`, stats, strings.TrimSuffix(dimLines, "、"), topLines)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	text, err := aiChat(ctx, apiBase, model, apiKey, timeoutSec,
		"你是数据安全风险评估报告撰写助手，语言专业、克制、以事实为据。", prompt)
	cancel()
	if err != nil || strings.TrimSpace(text) == "" {
		out.Method = "unavailable"
		out.Reason = errReason(err)
		out.Text = "【AI 叙述生成失败】" + out.Reason + "。统计摘要：" + stats
		s.audit.Log(userID, "生成", "报告素材", "风险分析章叙述生成失败："+errReason(err), "失败", ip)
		return out, nil
	}
	out.Text = strings.TrimSpace(text)
	out.Method = "llm"
	out.Reason = fmt.Sprintf("LLM 生成（基于 %d 条评定记录统计）", len(analyses))
	s.audit.Log(userID, "生成", "报告素材",
		fmt.Sprintf("风险分析章叙述生成完成（%d 字，项目 %d，未入库待评估员确认）",
			len([]rune(out.Text)), projectID), "成功", ip)
	return out, nil
}

// GenerateFindingsSummary L6：核查发现综述生成（写审计；不改库）。
func (s *RiskService) GenerateFindingsSummary(userID, projectID int64, ip string) (*ReportAIText, error) {
	techs, err := s.techRepo.ListTechCheckResults(projectID)
	if err != nil {
		return nil, err
	}
	var findings []string
	techCount := 0
	for _, t := range techs {
		if t.ReviewStatus != "confirmed" || strings.TrimSpace(t.Summary) == "" {
			continue
		}
		techCount++
		findings = append(findings, fmt.Sprintf("[技术核查/%s] %s：%s", t.CheckType, t.FileName, truncateGen(t.Summary, 120)))
	}
	evids, err := s.repo.ListConfirmedEvidenceFindings(projectID)
	if err != nil {
		return nil, err
	}
	evCount := 0
	for _, f := range evids {
		if strings.EqualFold(f.Category, "asset") {
			continue
		}
		evCount++
		findings = append(findings, fmt.Sprintf("[安全核查/%s] %s", f.Category, truncateGen(f.SummaryText, 120)))
	}
	if len(findings) == 0 {
		return nil, fmt.Errorf("暂无已复核确认的核查发现（请先在技术核查/证据导入页复核）")
	}
	stats := fmt.Sprintf("技术核查确认 %d 项、安全核查发现确认 %d 项", techCount, evCount)

	out := &ReportAIText{Kind: "findings_summary", Stats: stats}
	apiBase, model, apiKey, timeoutSec, ok := aiLLMReady()
	if !ok {
		out.Method = "unavailable"
		out.Reason = "LLM 未启用或不可达——请在 AI 增强页开启并测试连接"
		out.Text = "【AI 综述生成不可用】" + out.Reason + "。发现清单：" + strings.Join(findings, "；")
		s.audit.Log(userID, "生成", "报告素材", "核查发现综述生成降级（LLM 未启用）", "降级", ip)
		return out, nil
	}
	prompt := fmt.Sprintf(`请为数据安全风险评估报告撰写"核查发现综述"段落（技术核查与安全核查发现汇总解读）。
要求：
1) 结构：核查概况 → 主要发现归类解读 → 共性问题 → 后续风险分析衔接句；
2) 300-600 字，专业报告语言，仅基于下方发现清单，不得虚构；
3) 输出连续段落（2-4 段）。

核查发现清单：
%s`, strings.Join(findings, "\n"))
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	text, err := aiChat(ctx, apiBase, model, apiKey, timeoutSec,
		"你是数据安全风险评估报告撰写助手，语言专业、克制、以事实为据。", prompt)
	cancel()
	if err != nil || strings.TrimSpace(text) == "" {
		out.Method = "unavailable"
		out.Reason = errReason(err)
		out.Text = "【AI 综述生成失败】" + out.Reason + "。发现清单：" + strings.Join(findings, "；")
		s.audit.Log(userID, "生成", "报告素材", "核查发现综述生成失败："+errReason(err), "失败", ip)
		return out, nil
	}
	out.Text = strings.TrimSpace(text)
	out.Method = "llm"
	out.Reason = fmt.Sprintf("LLM 生成（%s）", stats)
	s.audit.Log(userID, "生成", "报告素材",
		fmt.Sprintf("核查发现综述生成完成（%d 字，项目 %d，未入库待评估员确认）",
			len([]rune(out.Text)), projectID), "成功", ip)
	return out, nil
}
