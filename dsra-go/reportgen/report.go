package reportgen

import (
	"fmt"
	"sort"
)

// ---------------------------------------------------------------------------
// GB/T 45577-2025 完整报告装配（开发方案 P4）
//
// 输入为服务层整备好的扁平行数据（本包不感知业务模型与存储），
// 章节结构与文案对齐《网络数据安全风险评估报告》模板（附录 B of DSRA-PLAN-2026-001）。
// ---------------------------------------------------------------------------

// AssessmentReport 完整报告装配输入。
type AssessmentReport struct {
	Info               ReportInfo
	BasicInfo          map[string]string
	Team               [][]string     // 姓名/部门/职务/角色/任务分工
	TeamRange          string         // 评估时间范围描述
	BusinessSystems    [][]string     // 系统名称/描述/数据类型/用户规模
	DataClassification [][]string     // 数据名称/类别/级别/体量/存储位置
	DataActivities     [][]string     // 活动类型/描述/主体/目的
	SecurityMeasures   [][]string     // 类型/名称/落实情况
	SecurityIncidents  [][]string     // 事件名称/日期/内容/结果
	Risks              [][]string     // 序号/维度/类别/描述/来源（第4章+附录B）
	Analysis           [][]string     // 序号/风险/危害/可能性/得分/等级（第7章）
	LevelCounts        map[string]int // 标准等级 → 数量（重大/高/中/低/轻微）
	Disposals          [][]string     // 风险/措施/责任人/期限/状态（第8章）
	RiskSources        []string       // 附录A 风险源清单
	InterviewSummary   [][]string     // 判定/数量（第2章辅助）
	TechFindings       [][]string     // 技术核查发现（层次A+导入证据，已确认）
	InterviewGroups   []InterviewGroup // 调研访谈明细（按评估大项分组）
	// 报告编辑能力（对齐 Python 报告预览/编辑）：评估员分章补充说明
	EditorNotes        map[string]string // 章节号("1".."10") → 补充说明（渲染于第 9 章末尾）
	// 数据流图（GB/T 45577 7.4，第 3 章呈现）：前端画布保存的结构
	FlowTitle          string
	FlowNodes          [][]string // 节点名/类型/说明
	FlowEdges          [][]string // 源节点/目标节点/传输数据/说明
	GeneratedAt        string
}

// InterviewGroup 调研访谈明细分组（按评估大项）。
type InterviewGroup struct {
	Category string     // 评估大项名称
	Items    [][]string // 题号/评估内容/判定结果/备注
}

// standardLevelOrder 标准等级固定序（重大→高→中→低→轻微）。
var standardLevelOrder = []string{"重大", "高", "中", "低", "轻微"}

// BuildAssessmentReport 装配完整 GB/T 报告（前置件 + 10 章 + 附录 A/B）。
func BuildAssessmentReport(r *AssessmentReport) *Doc {
	d := NewDoc()
	org := r.Info.Organization

	// ---- 封面 ----
	d.AddCentered(r.Info.Title, 26, true)
	d.AddCentered(org, 16, false)
	d.AddCentered("依据 GB/T 45577-2025", 12, false)
	d.AddCentered(r.GeneratedAt, 12, false)

	// ---- 目录 ----
	d.AddPageBreak()
	d.AddHeading("目录", 1)
	for _, t := range TableOfContents {
		d.AddParagraph(t.Chapter + "  ……  " + t.Page)
	}

	// ---- 声明 ----
	d.AddPageBreak()
	d.AddHeading("声明", 1)
	for _, line := range splitSentences(DisclaimerTmpl(org)) {
		d.AddParagraph(line)
	}
	d.AddHeading("评估依据", 2)
	for _, b := range AssessmentBasis {
		d.AddParagraph(b)
	}

	// ---- 基本信息表 ----
	d.AddPageBreak()
	d.AddHeading("基本信息表", 1)
	infoRows := make([][]string, 0, len(BasicInfoFields))
	for _, f := range BasicInfoFields {
		infoRows = append(infoRows, []string{f, r.BasicInfo[f]})
	}
	d.AddTable([]string{"项目", "内容"}, infoRows, []int{3200, 6400})

	// ---- 1 评估概述 ----
	d.AddPageBreak()
	d.AddHeading("1 评估概述", 1)
	d.AddHeading("1.1 评估对象", 2)
	d.AddParagraph(fmt.Sprintf(
		"本次评估对象为 %s。评估范围覆盖其网络数据、网络数据处理活动以及相关网络基础设施，"+
			"重点包括数据处理活动全生命周期（收集、存储、使用加工、传输、提供、公开、删除等）"+
			"中的数据安全风险。", org))
	d.AddHeading("1.2 评估依据", 2)
	for _, b := range AssessmentBasis {
		d.AddParagraph(b)
	}
	d.AddHeading("1.3 评估方法", 2)
	d.AddParagraph("本次评估依据 GB/T 45577-2025 给出的风险评估方法，通过信息收集、调研访谈、" +
		"技术核查与风险分析等环节开展：①以调研访谈核对管理要求落实情况；" +
		"②以技术核查（配置基线、账号权限、敏感数据发现、证书与日志检查）获取客观证据；" +
		"③对已识别风险按危害程度与发生可能性进行定性与定量相结合的评价，形成风险等级。")

	// ---- 2 评估工作开展情况 ----
	d.AddPageBreak()
	addEditorNoteDoc(d, r, "1")

	d.AddHeading("2 评估工作开展情况", 1)
	d.AddHeading("2.1 评估团队", 2)
	if len(r.Team) > 0 {
		d.AddTable([]string{"姓名", "部门", "职务", "角色", "任务分工"}, r.Team,
			[]int{1600, 2000, 2000, 1800, 2238})
	} else {
		d.AddParagraph("评估团队信息待补充。")
	}
	if r.TeamRange != "" {
		d.AddParagraph("评估时间范围：" + r.TeamRange + "。")
	}
	d.AddHeading("2.2 调研访谈完成情况", 2)
	if len(r.InterviewSummary) > 0 {
		d.AddTable([]string{"判定结果", "数量"}, r.InterviewSummary, []int{4000, 5600})
		d.AddParagraph("以上判定结果为评估员人工复核确认后的口径；技术核查自动判定结果仅作为辅助证据。")
	} else {
		d.AddParagraph("调研访谈结果待录入。")
	}
	if len(r.InterviewGroups) > 0 {
		d.AddHeading("2.3 调研访谈明细", 2)
		for _, g := range r.InterviewGroups {
			d.AddHeading("评估大项："+g.Category, 3)
			d.AddTable([]string{"题号", "评估内容", "判定结果", "备注"}, g.Items,
				[]int{1600, 4400, 1600, 2038})
		}
	}

	// ---- 3 网络数据和网络数据处理活动识别 ----
	d.AddPageBreak()
	addEditorNoteDoc(d, r, "2")

	d.AddHeading("3 网络数据和网络数据处理活动识别", 1)
	d.AddHeading("3.1 业务系统情况", 2)
	if len(r.BusinessSystems) > 0 {
		d.AddTable([]string{"系统名称", "描述", "数据类型", "用户规模"}, r.BusinessSystems,
			[]int{2200, 3200, 2600, 1638})
	} else {
		d.AddParagraph("未录入业务系统信息。")
	}
	d.AddHeading("3.2 数据分类分级情况", 2)
	if len(r.DataClassification) > 0 {
		d.AddTable([]string{"数据名称", "类别", "级别", "体量", "存储位置"}, r.DataClassification,
			[]int{2400, 1800, 1400, 1800, 2238})
	} else {
		d.AddParagraph("未录入数据分类分级信息。")
	}
	d.AddHeading("3.3 数据处理活动情况", 2)
	if len(r.DataActivities) > 0 {
		d.AddTable([]string{"活动类型", "描述", "数据主体", "处理目的"}, r.DataActivities,
			[]int{1600, 3400, 2200, 2438})
	} else {
		d.AddParagraph("未录入数据处理活动信息。")
	}

	// ---- 3.x 数据流图（前端画布保存，GB/T 45577 7.4）----
	if len(r.FlowNodes) > 0 {
		d.AddHeading("3.4 数据流图", 2)
		if r.FlowTitle != "" {
			d.AddParagraph("数据流图：" + r.FlowTitle)
		}
		nodeRows := make([][]string, 0, len(r.FlowNodes))
		for _, n := range r.FlowNodes {
			name, typ, desc := "", "", ""
			if len(n) > 0 {
				name = n[0]
			}
			if len(n) > 1 {
				typ = n[1]
			}
			if len(n) > 2 {
				desc = n[2]
			}
			nodeRows = append(nodeRows, []string{name, typ, desc})
		}
		d.AddTable([]string{"节点", "类型", "说明"}, nodeRows, []int{2600, 1800, 5238})
		edgeRows := make([][]string, 0, len(r.FlowEdges))
		for _, e := range r.FlowEdges {
			src, dst, data, note := "", "", "", ""
			if len(e) > 0 {
				src = e[0]
			}
			if len(e) > 1 {
				dst = e[1]
			}
			if len(e) > 2 {
				data = e[2]
			}
			if len(e) > 3 {
				note = e[3]
			}
			edgeRows = append(edgeRows, []string{src, dst, data, note})
		}
		if len(edgeRows) > 0 {
			d.AddTable([]string{"源节点", "目标节点", "传输数据", "说明"}, edgeRows, []int{2200, 2200, 2600, 2638})
		}
	}

	// ---- 4 网络数据安全风险识别 ----
	d.AddPageBreak()
	addEditorNoteDoc(d, r, "3")

	d.AddHeading("4 网络数据安全风险识别", 1)
	if len(r.Risks) > 0 {
		d.AddParagraph(fmt.Sprintf("经调研访谈与技术核查，共识别数据安全风险 %d 项，分布情况如下表所示。", len(r.Risks)))
		d.AddTable([]string{"序号", "风险维度", "风险类别", "风险描述", "风险来源"}, r.Risks,
			[]int{800, 1800, 1600, 3800, 1638})
	} else {
		d.AddParagraph("报告期内未识别到网络数据安全风险（或风险识别信息待录入）。")
	}

	// ---- 5 安全事件情况 ----
	d.AddPageBreak()
	addEditorNoteDoc(d, r, "4")

	d.AddHeading("5 安全事件情况", 1)
	if len(r.SecurityIncidents) > 0 {
		d.AddTable([]string{"事件名称", "日期", "事件内容", "处置结果"}, r.SecurityIncidents,
			[]int{2000, 1600, 3400, 2638})
	} else {
		d.AddParagraph("报告期内未发生网络数据安全事件（或未收集到相关记录，请人工核实）。")
	}

	// ---- 6 关键业务和供应链网络安全情况 ----
	d.AddPageBreak()
	addEditorNoteDoc(d, r, "5")

	d.AddHeading("6 关键业务和供应链网络安全情况", 1)
	d.AddParagraph(fmt.Sprintf(
		"%s 应对其关键业务所依赖的外部服务与供应链环节进行梳理，包括云服务、外包处理、"+
			"数据合作方与共享接口等，并评估其数据安全保护能力与违约责任约束。", org))
	d.AddParagraph("本章节内容需结合被评估单位提供的合同、合作协议与供应链清单进行人工核实与补充。" +
		"若评估范围内涉及重要数据委托处理或共同处理，应在报告中明确各方安全责任边界。")

	// ---- 7 风险分析与评价 ----
	d.AddPageBreak()
	addEditorNoteDoc(d, r, "6")

	d.AddHeading("7 风险分析与评价", 1)
	d.AddParagraph("风险等级按 GB/T 45577-2025 第 9.3 节定性矩阵评定（危害程度 5 级 × 发生可能性 3 级，" +
		"对应重大/高/中/低/轻微五级），乘积法得分（附录 D.3，R=σ×V）作为量化参考。" +
		"自动判定结果经评估员人工复核确认。")
	if len(r.Analysis) > 0 {
		d.AddTable([]string{"序号", "风险名称", "危害程度", "发生可能性", "风险得分", "风险等级"},
			r.Analysis, []int{700, 3200, 1300, 1300, 1100, 2038})
	}
	if len(r.LevelCounts) > 0 {
		d.AddHeading("7.1 风险分布", 2)
		var distRows [][]string
		for _, lv := range standardLevelOrder {
			distRows = append(distRows, []string{lv, fmt.Sprintf("%d", r.LevelCounts[lv])})
		}
		d.AddTable([]string{"标准风险等级", "风险数量"}, distRows, []int{4000, 5600})
	}

	// ---- 8 风险处置建议 ----
	d.AddPageBreak()
	addEditorNoteDoc(d, r, "7")

	d.AddHeading("8 风险处置建议", 1)
	if len(r.Disposals) > 0 {
		d.AddTable([]string{"风险", "处置措施", "责任人", "期限", "状态"}, r.Disposals,
			[]int{1800, 3800, 1600, 1400, 1038})
	} else {
		d.AddParagraph("风险处置建议待录入。")
	}

	// ---- 9 评估结论 ----
	d.AddPageBreak()
	addEditorNoteDoc(d, r, "8")

	d.AddHeading("9 评估结论", 1)
	total := 0
	var parts []string
	for _, lv := range standardLevelOrder {
		n := r.LevelCounts[lv]
		total += n
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%s风险 %d 项", lv, n))
		}
	}
	if total == 0 {
		d.AddParagraph("本次评估未形成风险结论（风险识别与分析信息待录入），请在完成评估工作后重新生成报告。")
	} else {
		d.AddParagraph(fmt.Sprintf("本次评估共识别数据安全风险 %d 项，其中 %s。",
			total, joinCN(parts)))
		if r.LevelCounts["重大"] > 0 || r.LevelCounts["高"] > 0 {
			d.AddParagraph(fmt.Sprintf("评估发现%s风险共 %d 项，建议 %s 立即组织整改，"+
				"并限期完成风险处置与复核验证。",
				levelPhrase(r.LevelCounts["重大"], r.LevelCounts["高"]),
				r.LevelCounts["重大"]+r.LevelCounts["高"], org))
		}
		d.AddParagraph("评估结论为评估员基于报告期内取证材料与复核确认后的判定作出；" +
			"被评估方应结合整改计划持续跟踪风险处置情况。")
	}

	// ---- 10 签字确认 ----
	d.AddPageBreak()
	addEditorNoteDoc(d, r, "9")

	d.AddHeading("10 签字确认", 1)
	d.AddParagraph("被评估方（盖章）：")
	d.AddParagraph("评估方（盖章）：")
	d.AddParagraph("日期：　　　年　　月　　日")
	d.AddTable([]string{"角色", "姓名", "签字", "日期"},
		[][]string{
			{"评估项目负责人", "", "", ""},
			{"数据安全负责人", "", "", ""},
			{"被评估方负责人", "", "", ""},
		}, []int{2600, 2200, 2600, 2238})

	addEditorNoteDoc(d, r, "10")

	// ---- 技术核查发现 ----
	if len(r.TechFindings) > 0 {
		d.AddPageBreak()
		d.AddHeading("技术核查发现", 1)
		d.AddParagraph("以下为技术核查（层次 A 配置基线、账号权限、敏感数据、证书日志）与证据导入中经评估员人工复核确认的发现。" +
			"自动判定仅为草稿，以下内容已由评估员确认。")
		d.AddTable([]string{"序号", "规则/来源", "判定", "说明"}, r.TechFindings,
			[]int{800, 2200, 1200, 5400})
	}

	// ---- 附录A 数据安全风险源清单 ----
	d.AddPageBreak()
	d.AddHeading("附录A 数据安全风险源清单", 1)
	if len(r.RiskSources) > 0 {
		rows := make([][]string, 0, len(r.RiskSources))
		for i, s := range r.RiskSources {
			rows = append(rows, []string{fmt.Sprintf("%d", i+1), s})
		}
		d.AddTable([]string{"序号", "风险源"}, rows, []int{1000, 8600})
	} else {
		d.AddParagraph("未收集到风险源清单。")
	}

	// ---- 附录B 数据安全风险清单 ----
	d.AddPageBreak()
	d.AddHeading("附录B 数据安全风险清单", 1)
	if len(r.Risks) > 0 {
		rows := make([][]string, 0, len(r.Risks))
		for _, row := range r.Risks {
			rows = append(rows, []string{row[0], row[3], riskLevelByIndex(r, row[0])})
		}
		d.AddTable([]string{"序号", "风险名称（描述）", "等级"}, rows, []int{900, 6900, 1800})
	} else {
		d.AddParagraph("无风险清单。")
	}
	return d
}

// riskLevelByIndex 由分析表按序号取标准等级（附录B 使用）。
func riskLevelByIndex(r *AssessmentReport, seq string) string {
	for _, a := range r.Analysis {
		if a[0] == seq {
			return a[5]
		}
	}
	return "—"
}

func levelPhrase(critical, high int) string {
	if critical > 0 && high > 0 {
		return "重大与高"
	}
	if critical > 0 {
		return "重大"
	}
	return "高"
}

func joinCN(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += "、"
		}
		out += p
	}
	return out
}

// DisclaimerTmpl 声明模板（组织名代入）。
func DisclaimerTmpl(org string) string {
	return "本报告是 " + org + " 的数据安全风险评估报告。评估结论依据被评估方当时的安全状态作出；" +
		"报告中的风险判定结果均为评估员人工复核确认后的口径。" +
		"被评估方对所提供材料的真实性、完整性负责；评估方对报告中涉及的敏感信息承担保密义务。" +
		"本报告仅用于委托评估目的，未经双方同意不得向第三方提供。"
}

// splitSentences 按句号/分号分段。
func splitSentences(s string) []string {
	var out []string
	var cur []rune
	for _, r := range s {
		cur = append(cur, r)
		if r == '。' || r == '；' {
			out = append(out, stringsTrim(string(cur)))
			cur = nil
		}
	}
	if len(cur) > 0 {
		out = append(out, stringsTrim(string(cur)))
	}
	return out
}

func stringsTrim(s string) string {
	return trimSpaces(s)
}

func trimSpaces(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}

// sortedLevelKeys 供调用方按固定序输出等级（保留导出）。
func SortedLevelKeys() []string {
	out := append([]string(nil), standardLevelOrder...)
	sort.Strings(out)
	return out
}

// addEditorNoteDoc 章节末尾就地并入评估员补充说明（报告编辑能力）。
func addEditorNoteDoc(d *Doc, r *AssessmentReport, ch string) {
	if txt, ok := r.EditorNotes[ch]; ok && txt != "" {
		d.AddHeading("评估员补充说明（第 "+ch+" 章）", 3)
		d.AddParagraph(txt)
	}
}
