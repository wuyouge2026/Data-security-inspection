package services

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dsra-go/models"
	"dsra-go/repositories"
	"dsra-go/reportgen"
	"dsra-go/riskengine"
)

// ReportService 报告生成服务（P4）：数据装配 → docx/PDF 同源输出 → 历史登记。
type ReportService struct {
	projects *repositories.ProjectRepo
	risks    *repositories.RiskRepo
	team     *repositories.TeamRepo
	survey   *repositories.SurveyRepo
	history  *repositories.HistoryRepo
	interviews *repositories.InterviewRepo
	techChecks *repositories.TechCheckRepo
	evidenceImports *repositories.EvidenceImportRepo
	edits    *repositories.ReportEditRepo
	flow     *repositories.FlowDiagramRepo
	audit    *AuditService
}

// ReportService 依赖在 services.New 中注入。

// ReportData 完整报告数据（服务层装配产物）。
type ReportData struct {
	Project        *models.Project
	InterviewItems []*models.InterviewItem
	Team           []*models.AssessmentTeamMember
	BusinessSystems []*models.BusinessSystem
	DataClassification []*models.DataClassification
	DataActivities []*models.DataActivity
	SecurityMeasures []*models.SecurityMeasure
	SecurityIncidents []*models.SecurityIncident
	Risks          []*models.Risk
	Analyses       map[int64]*models.RiskAnalysis
	Disposals      map[int64]*models.RiskDisposal
	InterviewResults []*models.InterviewResult
	TechCheckResults []models.TechCheckResult
	EvidenceFindings []repositories.FindingRow
	EditorNotes     map[string]string `json:"editor_notes,omitempty"`
	FlowDiagram     *FlowDiagramView  `json:"flow_diagram,omitempty"`
	GeneratedAt    time.Time
}

// FlowDiagramView 报告数据流图视图（前端画布结构透传）。
type FlowDiagramView struct {
	Title string            `json:"title"`
	Nodes []map[string]any  `json:"nodes"`
	Edges []map[string]any  `json:"edges"`
}

// Assemble 装配项目全部报告数据（NULL 规整由各仓储承担）。
func (s *ReportService) Assemble(projectID int64) (*ReportData, error) {
	p, err := s.projects.GetByID(projectID)
	if err != nil {
		return nil, fmt.Errorf("项目不存在: %w", err)
	}
	data := &ReportData{
		Project: p,
		GeneratedAt: time.Now(),
		EditorNotes: map[string]string{},
	}
	if data.Team, err = s.team.ListMembers(projectID); err != nil {
		return nil, err
	}
	if data.BusinessSystems, err = s.survey.ListBusinessSystems(projectID); err != nil {
		return nil, err
	}
	if data.DataClassification, err = s.survey.ListDataClassification(projectID); err != nil {
		return nil, err
	}
	if data.DataActivities, err = s.survey.ListDataActivities(projectID); err != nil {
		return nil, err
	}
	if data.SecurityMeasures, err = s.survey.ListSecurityMeasures(projectID); err != nil {
		return nil, err
	}
	if data.SecurityIncidents, err = s.survey.ListSecurityIncidents(projectID); err != nil {
		return nil, err
	}
	if data.Risks, err = s.risks.ListRisks(projectID, ""); err != nil {
		return nil, err
	}
	analyses, err := s.risks.ListAnalysis(projectID)
	if err != nil {
		return nil, err
	}
	data.Analyses = map[int64]*models.RiskAnalysis{}
	for _, a := range analyses {
		data.Analyses[a.RiskID] = a
	}
	data.Disposals = map[int64]*models.RiskDisposal{}
	for _, r := range data.Risks {
		if d, err := s.risks.GetDisposal(r.ID); err == nil {
			data.Disposals[r.ID] = d
		}
	}
	if data.InterviewItems, err = s.interviews.ListItems(""); err != nil {
		return nil, err
	}
	if data.InterviewResults, err = s.interviews.ListResults(projectID); err != nil {
		return nil, err
	}
	// 技术核查结果（仅已确认）
	tcList, err := s.techChecks.ListTechCheckResults(projectID)
	if err == nil {
		for _, tc := range tcList {
			if tc.ReviewStatus == "confirmed" {
				data.TechCheckResults = append(data.TechCheckResults, tc)
			}
		}
	} else {
		// AUD-P3：查询失败不再静默——报告数据标注读取失败（交付缺章可感知）。
		data.EditorNotes["技术核查"] = "⚠️ 技术核查数据读取失败（" + err.Error() + "），本章内容可能不完整"
	}
	// 证据导入 findings（仅已确认）
	efList, err := s.evidenceImports.ListFindings(projectID, 0, "confirmed")
	if err == nil {
		data.EvidenceFindings = efList
	} else {
		data.EditorNotes["证据导入"] = "⚠️ 证据导入数据读取失败（" + err.Error() + "），本章内容可能不完整"
	}
	return data, nil
}

// toReportgen 转换为 reportgen 装配输入（章节行数据）。
func (d *ReportData) toReportgen() *reportgen.AssessmentReport {
	p := d.Project
	out := &reportgen.AssessmentReport{
		Info: reportgen.ReportInfo{
			Title:        "数据安全风险评估报告",
			Organization: p.Organization,
		},
		BasicInfo: map[string]string{
			"被评估方_单位名称":         p.Organization,
			"被评估方_统一社会信用代码": p.OrganizationCode,
			"被评估方_单位地址":         p.Address,
			"联系人_姓名":             p.ContactPerson,
			"联系人_联系方式":           p.ContactPhone,
			"网络数据安全负责人":        p.DataSecurityOfficer,
		},
		TeamRange: fmt.Sprintf("%s 至 %s", p.AssessmentStartDate, p.AssessmentEndDate),
		GeneratedAt: d.GeneratedAt.Format("2006 年 01 月 02 日"),
	}
	for _, m := range d.Team {
		out.Team = append(out.Team, []string{m.Name, m.Department, m.Position, m.Role, m.TaskAllocation})
	}
	for _, b := range d.BusinessSystems {
		out.BusinessSystems = append(out.BusinessSystems, []string{b.Name, b.Description, b.DataTypes, b.UserScale})
	}
	for _, c := range d.DataClassification {
		out.DataClassification = append(out.DataClassification,
			[]string{c.DataName, c.DataCategory, c.DataLevel, c.DataVolume, c.StorageLocation})
	}
	for _, a := range d.DataActivities {
		out.DataActivities = append(out.DataActivities,
			[]string{a.ActivityType, a.ActivityDescription, a.DataSubject, a.ProcessingPurpose})
	}
	for _, m := range d.SecurityMeasures {
		out.SecurityMeasures = append(out.SecurityMeasures,
			[]string{m.MeasureType, m.MeasureName, m.ImplementationStatus, m.Description, m.EvaluationDate})
	}
	for _, i := range d.SecurityIncidents {
		out.SecurityIncidents = append(out.SecurityIncidents,
			[]string{i.IncidentName, i.IncidentDate, i.IncidentContent, i.IncidentResult})
	}
	for i, r := range d.Risks {
		out.Risks = append(out.Risks, []string{
			fmt.Sprintf("%d", i+1), r.RiskDimension, r.RiskCategory, r.RiskDescription, r.RiskSource,
		})
		if s := r.RiskSource; s != "" && !containsStr(out.RiskSources, s) {
			out.RiskSources = append(out.RiskSources, s)
		}
	}
	// 国家影响层条件化：仅“涉及核心数据”（关键信息基础设施口径的现有最近似项目属性）
	// 的项目在每条风险描述后追加“对国家而言”层；普通项目不含该层。
	if p.InvolvesCoreData {
		for _, row := range out.Risks {
			if len(row) >= 4 {
				row[3] += nationalLayerByDimension(row[1])
			}
		}
	}
	levelCounts := map[string]int{}
	ivCounts := map[string]int{}
	for i, r := range d.Risks {
		seq := fmt.Sprintf("%d", i+1)
		name := r.RiskDescription
		if a, ok := d.Analyses[r.ID]; ok {
			_, _, std := riskengine.AssessStandard(a.HazardLevel, a.Likelihood)
			out.Analysis = append(out.Analysis, []string{
				seq, name,
				riskengine.GetHazardLevelName(a.HazardLevel),
				riskengine.GetLikelihoodLevelName(a.Likelihood),
				fmt.Sprintf("%.0f", a.RiskScore), std,
			})
			levelCounts[std]++
		} else {
			out.Analysis = append(out.Analysis, []string{seq, name, "—", "—", "—", "待分析"})
		}
	}
	for _, r := range d.InterviewResults {
		ivCounts[r.Result]++
	}
	for _, v := range []string{"符合", "部分符合", "不符合", "不适用"} {
		if ivCounts[v] > 0 {
			out.InterviewSummary = append(out.InterviewSummary, []string{v, fmt.Sprintf("%d", ivCounts[v])})
		}
	}
	// 调研访谈明细（按评估大项分组）
	itemMap := map[int64]*models.InterviewItem{}
	for _, it := range d.InterviewItems {
		itemMap[it.ID] = it
	}
	groupIdx := map[string]int{}
	for _, r := range d.InterviewResults {
		it, ok := itemMap[r.ItemID]
		if !ok {
			continue
		}
		cat := it.MajorCategory
		if cat == "" {
			cat = "未分类"
		}
		gi, ok := groupIdx[cat]
		if !ok {
			out.InterviewGroups = append(out.InterviewGroups, reportgen.InterviewGroup{Category: cat})
			gi = len(out.InterviewGroups) - 1
			groupIdx[cat] = gi
		}
		content := it.Content
		if len([]rune(content)) > 80 {
			content = string([]rune(content)[:80]) + "…"
		}
		out.InterviewGroups[gi].Items = append(out.InterviewGroups[gi].Items, []string{
			it.ItemCode, content, r.Result, r.Notes,
		})
	}
	for i, r := range d.Risks {
		seq := fmt.Sprintf("%d", i+1)
		if dp, ok := d.Disposals[r.ID]; ok {
			out.Disposals = append(out.Disposals, []string{
				nameOf(r), dp.DisposalMeasures, dp.ResponsiblePerson, dp.Deadline, dp.CompletionStatus,
			})
		}
		_ = seq
	}
	out.LevelCounts = levelCounts

	// 技术核查发现（层次A + 导入证据，已确认）
	seq := 0
	for _, tc := range d.TechCheckResults {
		var findings []map[string]any
		if json.Unmarshal([]byte(tc.Findings), &findings) == nil {
			for _, f := range findings {
				seq++
				ruleID, _ := f["rule_id"].(string)
				verdict, _ := f["verdict"].(string)
				detail, _ := f["detail"].(string)
				verdictLabel := map[string]string{"pass":"符合","partial":"部分符合","fail":"不符合","not_found":"需人工核查","error":"核查异常"}[verdict]
				if verdictLabel == "" { verdictLabel = verdict }
				out.TechFindings = append(out.TechFindings, []string{
					fmt.Sprintf("%d", seq), ruleID, verdictLabel, detail,
				})
			}
		}
	}
	for _, ef := range d.EvidenceFindings {
		seq++
		verdictLabel := map[string]string{"pass":"符合","partial":"部分符合","fail":"不符合","not_found":"需人工核查","error":"核查异常"}[ef.Verdict]
		if verdictLabel == "" { verdictLabel = ef.Verdict }
		out.TechFindings = append(out.TechFindings, []string{
			fmt.Sprintf("%d", seq), ef.RuleID, verdictLabel, ef.SummaryText,
		})
	}
	// 报告编辑与数据流图透传（若调用方已回填）
	if len(d.EditorNotes) > 0 {
		out.EditorNotes = d.EditorNotes
	}
	if d.FlowDiagram != nil {
		out.FlowTitle = d.FlowDiagram.Title
		for _, n := range d.FlowDiagram.Nodes {
			row := make([]string, 0, 3)
			for _, k := range []string{"name", "type", "description"} {
				if v, ok := n[k].(string); ok {
					row = append(row, v)
				} else {
					row = append(row, "")
				}
			}
			out.FlowNodes = append(out.FlowNodes, row)
		}
		for _, e := range d.FlowDiagram.Edges {
			row := make([]string, 0, 4)
			for _, k := range []string{"source", "target", "data", "description"} {
				if v, ok := e[k].(string); ok {
					row = append(row, v)
				} else {
					row = append(row, "")
				}
			}
			out.FlowEdges = append(out.FlowEdges, row)
		}
	}
	return out

}

func nameOf(r *models.Risk) string {
	if len([]rune(r.RiskDescription)) > 24 {
		return string([]rune(r.RiskDescription)[:24]) + "…"
	}
	return r.RiskDescription
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// nationalLayerByDimension 国家影响层句子（按风险维度，条件追加用）。
// 触发口径：仅 InvolvesCoreData=true（关键信息基础设施口径的现有最近似项目属性）。
func nationalLayerByDimension(dim string) string {
	m := map[string]string{
		"数据安全管理": "对国家而言，数据安全管理体系失效将削弱国家数据安全监管要求在本单位的落地，重要数据保护责任难以闭环。",
		"数据处理活动": "对国家而言，数据处理活动涉及重要数据流动与出境环节，失控可能危害国家数据主权与安全利益。",
		"数据安全技术": "对国家而言，承载重要数据的基础设施防护失效，可能被境外攻击者渗透利用，危及国家安全。",
		"个人信息保护": "对国家而言，大规模个人信息违规处理损害社会公共利益，削弱国家个人信息保护制度的实施根基。",
	}
	if s, ok := m[dim]; ok {
		return s
	}
	return "对国家而言，上述风险失控可能危及国家安全、公共利益和社会稳定。"
}

// nextVersion 报告版次：docx/PDF 同版（按 docx 计数）；xlsx 独立计数。
// 修复 P3：此前 xlsx 不入计数，反复生成 Excel 始终 V1.0 同名覆盖。每 5 次进一位。
func (s *ReportService) nextVersion(projectID int64, ext string) string {
	countExt := ".docx"
	if ext == "xlsx" {
		countExt = ".xlsx"
	}
	n, err := s.history.CountReportHistoryByExt(projectID, countExt)
	if err != nil {
		n = 0
	}
	return fmt.Sprintf("V%d.%d", n/5+1, n%5)
}

func (s *ReportService) generate(userID, projectID int64, outDir, ext, ip string) (string, error) {
	p, err := s.projects.GetByID(projectID)
	if err != nil {
		return "", err
	}
	data, err := s.Assemble(projectID)
	if err != nil {
		return "", err
	}
	// 报告编辑与数据流图并入（预览/编辑能力对齐）
	data.EditorNotes = map[string]string{}
	if edits, eerr := s.edits.ListByProject(projectID); eerr == nil {
		for _, e := range edits {
			data.EditorNotes[e.Chapter] = e.Content
		}
	}
	if fd, ferr := s.flow.Get(projectID); ferr == nil && fd != nil {
		var nodes, edges []map[string]any
		_ = json.Unmarshal([]byte(fd.NodesJSON), &nodes)
		_ = json.Unmarshal([]byte(fd.EdgesJSON), &edges)
		if len(nodes) > 0 {
			data.FlowDiagram = &FlowDiagramView{Title: fd.Title, Nodes: nodes, Edges: edges}
		}
	}
	view := data.toReportgen()
	version := s.nextVersion(projectID, ext)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	base := fmt.Sprintf("%s_数据安全风险评估报告_%s.%s",
		sanitizeName(p.Name), version, ext)
	path := filepath.Join(outDir, base)

	switch ext {
	case "pdf":
		err = reportgen.SaveAssessmentReportPDF(view, path)
	case "xlsx":
		err = reportgen.SaveAssessmentReportXLSX(view, path)
	default:
		err = reportgen.BuildAssessmentReport(view).Save(path)
	}
	if err != nil {
		s.audit.Log(userID, "导出", "报告生成",
			fmt.Sprintf("项目 %d 报告（%s）生成失败", projectID, ext), "失败："+err.Error(), ip)
		return "", err
	}
	if _, err = s.history.SaveReportHistory(projectID, version, path, userID); err != nil {
		return "", err
	}
	s.audit.Log(userID, "导出", "报告生成",
		fmt.Sprintf("项目 %d 报告（%s / %s）已生成：%s", projectID, version, ext, path), "成功", ip)
	return path, nil
}

// GenerateDocx 生成 Word 报告（GB/T 45577 完整结构）。
func (s *ReportService) GenerateDocx(userID, projectID int64, outDir, ip string) (string, error) {
	return s.generate(userID, projectID, outDir, "docx", ip)
}

// GeneratePDF 生成 PDF 报告（中文字体缺失时返回诊断错误）。
func (s *ReportService) GeneratePDF(userID, projectID int64, outDir, ip string) (string, error) {
	return s.generate(userID, projectID, outDir, "pdf", ip)
}

// ListHistory 项目报告历史。
func (s *ReportService) ListHistory(projectID int64) ([]repositories.ReportHistoryRecord, error) {
	return s.history.ListReportHistory(projectID)
}

// ReportPreview 报告预览（装配数据 + 章节编辑 + 数据流图）。
func (s *ReportService) Preview(projectID int64) (*ReportData, error) {
	data, err := s.Assemble(projectID)
	if err != nil {
		return nil, err
	}
	data.EditorNotes = map[string]string{}
	if edits, eerr := s.edits.ListByProject(projectID); eerr == nil {
		for _, e := range edits {
			data.EditorNotes[e.Chapter] = e.Content
		}
	}
	if fd, ferr := s.flow.Get(projectID); ferr == nil && fd != nil {
		var nodes, edges []map[string]any
		_ = json.Unmarshal([]byte(fd.NodesJSON), &nodes)
		_ = json.Unmarshal([]byte(fd.EdgesJSON), &edges)
		if len(nodes) > 0 {
			data.FlowDiagram = &FlowDiagramView{Title: fd.Title, Nodes: nodes, Edges: edges}
		}
	}
	return data, nil
}

// SaveEdit 保存章节编辑（写审计）。
func (s *ReportService) SaveEdit(userID, projectID int64, chapter, content, ip string) error {
	if err := s.edits.UpsertEdit(projectID, chapter, content, userID); err != nil {
		return err
	}
	s.audit.Log(userID, "编辑", "报告生成",
		fmt.Sprintf("项目 %d 报告第 %s 章补充说明已保存（%d 字）", projectID, chapter, len(content)),
		"成功", ip)
	return nil
}

// SaveFlowDiagram 保存数据流图（前端画布结构，项目唯一 UPSERT）。
func (s *ReportService) SaveFlowDiagram(userID, projectID int64, title, nodesJSON, edgesJSON, ip string) error {
	if err := s.flow.Upsert(projectID, repositories.FlowDiagram{
		Title: title, NodesJSON: nodesJSON, EdgesJSON: edgesJSON,
	}); err != nil {
		return err
	}
	s.audit.Log(userID, "保存", "数据流图",
		fmt.Sprintf("项目 %d 数据流图已保存：%s", projectID, title), "成功", ip)
	return nil
}

// GetFlowDiagram 读取数据流图（无图返回 nil, nil）。
func (s *ReportService) GetFlowDiagram(projectID int64) (*repositories.FlowDiagram, error) {
	fd, err := s.flow.Get(projectID)
	if err != nil {
		return nil, nil
	}
	return fd, nil
}

// GenerateExcel 导出 Excel 报告（多工作表数据底稿，对齐 Python format_combo 第三格式）。
func (s *ReportService) GenerateExcel(userID, projectID int64, outDir, ip string) (string, error) {
	return s.generate(userID, projectID, outDir, "xlsx", ip)
}
