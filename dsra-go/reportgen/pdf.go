package reportgen

import (
	"fmt"
	"math"
	"os"
	"strings"

	"github.com/go-pdf/fpdf"
)

// ---------------------------------------------------------------------------
// PDF 报告输出（P4）：与 docx 同源章节装配，中文字体运行时加载（Windows SimHei），
// 图表以矢量图元直接绘制。字体缺失时返回诊断错误（docx 输出不受影响）。
// ---------------------------------------------------------------------------

var fontCandidates = []string{
	`C:\Windows\Fonts\simfang.ttf`, // 仿宋（GB/T 9704 正文标准字体）
	`C:\Windows\Fonts\simhei.ttf`,
	`C:\Windows\Fonts\msyh.ttf`,
	`C:\Windows\Fonts\msyhbd.ttf`,
	`/usr/share/fonts/truetype/wqy/wqy-microhei.ttc`,
}

// FindCJKFont 探测可用中文字体文件。
func FindCJKFont() string {
	for _, p := range fontCandidates {
		if st, err := os.Stat(p); err == nil && st.Size() > 1024*1024 &&
			!strings.HasSuffix(strings.ToLower(p), ".ttc") {
			return p
		}
	}
	return ""
}

type reportPDF struct {
	pdf      *fpdf.Fpdf
	font     string
	fangFont string
}

const (
	// GB/T 9704-2012 版面：A4，天头 37mm、地脚 35mm、订口（左）28mm、翻口（右）26mm，
	// 版心宽 156mm；每面 22 行（固定行距 28pt 由各渲染方法行高承载）。
	pageW     = 210.0
	marginL   = 28.0 // 订口
	marginR   = 26.0 // 翻口
	marginT   = 37.0 // 天头
	marginB   = 35.0 // 地脚
	contentW  = pageW - marginL - marginR // 156mm
	tableLineH = 5.0
)

func newReportPDF() (*reportPDF, error) {
	font := FindCJKFont()
	if font == "" {
		return nil, fmt.Errorf("未找到可用中文字体（候选：%s）；PDF 输出降级，请安装 SimHei 或使用 docx 导出",
			strings.Join(fontCandidates, " / "))
	}
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(marginL, marginT, marginL)
	pdf.SetRightMargin(marginR)
	pdf.SetAutoPageBreak(true, marginB)
	pdf.AddUTF8Font("SimHei", "", font)
	pdf.AliasNbPages("")
	pdf.SetFooterFunc(func() {
		pdf.SetY(-14)
		pdf.SetFont("SimHei", "", 9)
		pdf.SetTextColor(120, 130, 150)
		pdf.CellFormat(0, 8, fmt.Sprintf("第 %d 页 / 共 {nb} 页", pdf.PageNo()), "", 0, "C", false, 0, "")
	})
	pdf.SetTextColor(30, 41, 59)
	// 关键：显式创建首页。go-pdf/fpdf v0.9.0 在"隐式首页"（未 AddPage 直接绘制）
	// 场景下 OutputFileAndClose 会缺失 %PDF 文件头（本轮二分定位），显式创建则正常。
	pdf.AddPage()
	pdf.AddUTF8Font("SimHei", "", font)
	// GB/T 9704-2012：正文仿宋 / 二级标题楷体（系统字体探测，缺失回退 SimHei）
	fangFont := "SimHei"
	fangSongPath := `C:\Windows\Fonts\simfang.ttf`
	if _, ferr := os.Stat(fangSongPath); ferr == nil {
		pdf.AddUTF8Font("FangSong", "", fangSongPath)
		fangFont = "FangSong"
	}
	kaiTiPath := `C:\Windows\Fonts\simkai.ttf`
	if _, kerr := os.Stat(kaiTiPath); kerr == nil {
		pdf.AddUTF8Font("KaiTi", "", kaiTiPath)
	}
	return &reportPDF{pdf: pdf, font: font, fangFont: fangFont}, nil
}

func (p *reportPDF) pageBreak() { p.pdf.AddPage() }

func (p *reportPDF) h1(text string) {
	// GB/T 9704：一级标题 3号黑体
	p.pdf.SetFont("SimHei", "", 16)
	p.pdf.SetTextColor(0, 0, 0)
	p.pdf.MultiCell(contentW, 9.0, text, "", "L", false)
	p.pdf.Ln(2)
}

func (p *reportPDF) h2(text string) {
	// GB/T 9704：二级标题 3号楷体
	p.pdf.SetFont("KaiTi", "", 16)
	p.pdf.SetTextColor(0, 0, 0)
	p.pdf.MultiCell(contentW, 9.0, text, "", "L", false)
	p.pdf.Ln(1.5)
}

func (p *reportPDF) h3(text string) {
	// GB/T 9704：三级标题 3号仿宋加粗
	p.pdf.SetFont(p.fangFont, "", 16)
	p.pdf.SetTextColor(0, 0, 0)
	p.pdf.MultiCell(contentW, 9.0, "　　"+text, "", "L", false)
	p.pdf.Ln(1.0)
}

func (p *reportPDF) body(text string) {
	// GB/T 9704-2012 正文：3号仿宋（16pt），行距 28pt ≈ 9.88mm
	p.pdf.SetFont(p.fangFont, "", 16)
	p.pdf.SetTextColor(0, 0, 0)
	p.pdf.MultiCell(contentW, 9.88, "　　"+text, "", "L", false)
}

func (p *reportPDF) centered(text string, size float64) {
	p.pdf.SetFont("SimHei", "", size)
	p.pdf.SetTextColor(15, 23, 42)
	p.pdf.MultiCell(contentW, size*0.65, text, "", "C", false)
	p.pdf.Ln(1.5)
}

// pdfTable 表格：MultiCell 自适应行高（取行内最大底部）。
func (p *reportPDF) pdfTable(headers []string, rows [][]string, widthsMM []float64) {
	if len(headers) == 0 {
		return
	}
	n := len(headers)
	ws := make([]float64, n)
	total := 0.0
	for i, w := range widthsMM {
		if i >= n {
			break
		}
		ws[i] = w
		total += w
	}
	if total > contentW {
		for i := range ws {
			ws[i] = ws[i] * contentW / total
		}
	} else if total < contentW {
		scale := contentW / math.Max(total, 1)
		if total > 0 {
			for i := range ws {
				ws[i] *= scale
			}
		}
	}
	drawRow := func(cells []string, header bool) {
		y0 := p.pdf.GetY()
		if y0 > 265 { // 行前换页保护
			p.pdf.AddPage()
			y0 = p.pdf.GetY()
		}
		x := marginL
		maxY := y0
		p.pdf.SetFont("SimHei", "", 9.5)
		for i, c := range cells {
			if header {
				p.pdf.SetFillColor(30, 41, 59)
				p.pdf.SetTextColor(226, 232, 240)
			} else {
				p.pdf.SetFillColor(248, 250, 252)
				p.pdf.SetTextColor(51, 65, 85)
			}
			p.pdf.SetXY(x, y0)
			p.pdf.MultiCell(ws[i], tableLineH, c, "1", "L", true)
			if bottom := p.pdf.GetY(); bottom > maxY {
				maxY = bottom
			}
			x += ws[i]
		}
		p.pdf.SetY(maxY + 0.5)
	}
	drawRow(headers, true)
	for _, row := range rows {
		drawRow(row, false)
	}
	p.pdf.Ln(2)
}

// barChart 标准等级分布条形图（矢量图元）。
func (p *reportPDF) barChart(counts map[string]int) {
	order := standardLevelOrder
	colors := [][3]int{
		{0x7f, 0x1d, 0x1d}, {0xdc, 0x26, 0x26}, {0xf5, 0x9e, 0x0b}, {0x10, 0xb9, 0x81}, {0x64, 0x74, 0x8b},
	}
	maxC := 1
	for _, lv := range order {
		if counts[lv] > maxC {
			maxC = counts[lv]
		}
	}
	chartH, chartW := 60.0, contentW
	baseY := p.pdf.GetY() + chartH + 8
	barW := chartW / float64(len(order)) * 0.55
	gap := chartW / float64(len(order))

	p.pdf.SetDrawColor(148, 163, 184)
	p.pdf.SetLineWidth(0.3)
	p.pdf.Line(marginL, baseY, marginL+chartW, baseY)
	p.pdf.Line(marginL, baseY, marginL, baseY-chartH)

	p.pdf.SetFont("SimHei", "", 9.5)
	for i, lv := range order {
		c := counts[lv]
		h := chartH * float64(c) / float64(maxC)
		if c > 0 && h < 2 {
			h = 2
		}
		x := marginL + gap*float64(i) + (gap-barW)/2
		col := colors[i]
		p.pdf.SetFillColor(col[0], col[1], col[2])
		if c > 0 {
			p.pdf.Rect(x, baseY-h, barW, h, "F")
		}
		p.pdf.SetTextColor(51, 65, 85)
		p.pdf.SetXY(marginL+gap*float64(i), baseY-chartH-6)
		p.pdf.CellFormat(gap, 5, fmt.Sprintf("%d", c), "", 0, "C", false, 0, "")
		p.pdf.SetXY(marginL+gap*float64(i), baseY+1.5)
		p.pdf.CellFormat(gap, 5, lv, "", 0, "C", false, 0, "")
	}
	p.pdf.SetY(baseY + 9)
}

// SaveAssessmentReportPDF 生成完整 PDF 报告。
func SaveAssessmentReportPDF(r *AssessmentReport, path string) error {
	p, err := newReportPDF()
	if err != nil {
		return err
	}
	org := r.Info.Organization

	// 封面
	p.centered(r.Info.Title, 24)
	p.centered(org, 15)
	p.centered("依据 GB/T 45577-2025", 11)
	p.centered(r.GeneratedAt, 11)

	// 目录
	p.pageBreak()
	p.h1("目录")
	for _, t := range TableOfContents {
		p.body(t.Chapter + "  ……  " + t.Page)
	}

	// 声明
	p.pageBreak()
	p.h1("声明")
	for _, line := range splitSentences(DisclaimerTmpl(org)) {
		p.body(line)
	}
	p.h2("评估依据")
	for _, b := range AssessmentBasis {
		p.body(b)
	}

	// 基本信息表
	p.pageBreak()
	p.h1("基本信息表")
	infoRows := make([][]string, 0, len(BasicInfoFields))
	for _, f := range BasicInfoFields {
		infoRows = append(infoRows, []string{f, r.BasicInfo[f]})
	}
	p.pdfTable([]string{"项目", "内容"}, infoRows, []float64{55, 115})

	// 1 评估概述
	p.pageBreak()
	p.h1("1 评估概述")
	p.h2("1.1 评估对象")
	p.body(fmt.Sprintf("本次评估对象为 %s。评估范围覆盖其网络数据、网络数据处理活动以及相关网络基础设施，"+
		"重点包括数据处理活动全生命周期（收集、存储、使用加工、传输、提供、公开、删除等）中的数据安全风险。", org))
	p.h2("1.2 评估依据")
	for _, b := range AssessmentBasis {
		p.body(b)
	}
	p.h2("1.3 评估方法")
	p.body("本次评估依据 GB/T 45577-2025 给出的风险评估方法，通过信息收集、调研访谈、技术核查与风险分析等环节开展：" +
		"①以调研访谈核对管理要求落实情况；②以技术核查（配置基线、账号权限、敏感数据发现、证书与日志检查）获取客观证据；" +
		"③对已识别风险按危害程度与发生可能性进行定性与定量相结合的评价，形成风险等级。")

	// 2 评估工作开展情况
	p.pageBreak()
	addEditorNotePDF(p, r, "1")

	p.h1("2 评估工作开展情况")
	p.h2("2.1 评估团队")
	if len(r.Team) > 0 {
		p.pdfTable([]string{"姓名", "部门", "职务", "角色", "任务分工"}, r.Team,
			[]float64{28, 34, 34, 30, 40})
	} else {
		p.body("评估团队信息待补充。")
	}
	if r.TeamRange != "" {
		p.body("评估时间范围：" + r.TeamRange + "。")
	}
	p.h2("2.2 调研访谈完成情况")
	if len(r.InterviewSummary) > 0 {
		p.pdfTable([]string{"判定结果", "数量"}, r.InterviewSummary, []float64{80, 90})
		p.body("以上判定结果为评估员人工复核确认后的口径；技术核查自动判定结果仅作为辅助证据。")
	} else {
		p.body("调研访谈结果待录入。")
	}
	if len(r.InterviewGroups) > 0 {
		p.h2("2.3 调研访谈明细")
		for _, g := range r.InterviewGroups {
			p.h3("评估大项：" + g.Category)
			p.pdfTable([]string{"题号", "评估内容", "判定结果", "备注"}, g.Items,
				[]float64{28, 88, 28, 26})
		}
	}

	// 3 识别
	p.pageBreak()
	addEditorNotePDF(p, r, "2")

	p.h1("3 网络数据和网络数据处理活动识别")
	p.h2("3.1 业务系统情况")
	if len(r.BusinessSystems) > 0 {
		p.pdfTable([]string{"系统名称", "描述", "数据类型", "用户规模"}, r.BusinessSystems,
			[]float64{38, 54, 44, 34})
	} else {
		p.body("未录入业务系统信息。")
	}
	p.h2("3.2 数据分类分级情况")
	if len(r.DataClassification) > 0 {
		p.pdfTable([]string{"数据名称", "类别", "级别", "体量", "存储位置"}, r.DataClassification,
			[]float64{40, 30, 24, 30, 46})
	} else {
		p.body("未录入数据分类分级信息。")
	}
	p.h2("3.3 数据处理活动情况")
	if len(r.DataActivities) > 0 {
		p.pdfTable([]string{"活动类型", "描述", "数据主体", "处理目的"}, r.DataActivities,
			[]float64{28, 58, 38, 46})
	} else {
		p.body("未录入数据处理活动信息。")
	}

	// 4 风险识别
	p.pageBreak()
	// 3.4 数据流图（矢量绘制 + 结构表）
	if len(r.FlowNodes) > 0 {
		p.h2("3.4 数据流图")
		p.flowChart(r.FlowTitle, r.FlowNodes, r.FlowEdges)
	}

	addEditorNotePDF(p, r, "3")

	p.h1("4 网络数据安全风险识别")
	if len(r.Risks) > 0 {
		p.body(fmt.Sprintf("经调研访谈与技术核查，共识别数据安全风险 %d 项，分布情况如下表所示。", len(r.Risks)))
		p.pdfTable([]string{"序号", "风险维度", "风险类别", "风险描述", "风险来源"}, r.Risks,
			[]float64{14, 30, 27, 66, 33})
	} else {
		p.body("报告期内未识别到网络数据安全风险（或风险识别信息待录入）。")
	}

	// 5 安全事件
	p.pageBreak()
	addEditorNotePDF(p, r, "4")

	p.h1("5 安全事件情况")
	if len(r.SecurityIncidents) > 0 {
		p.pdfTable([]string{"事件名称", "日期", "事件内容", "处置结果"}, r.SecurityIncidents,
			[]float64{34, 27, 58, 51})
	} else {
		p.body("报告期内未发生网络数据安全事件（或未收集到相关记录，请人工核实）。")
	}

	// 6 供应链
	p.pageBreak()
	addEditorNotePDF(p, r, "5")

	p.h1("6 关键业务和供应链网络安全情况")
	p.body(fmt.Sprintf("%s 应对其关键业务所依赖的外部服务与供应链环节进行梳理，包括云服务、外包处理、"+
		"数据合作方与共享接口等，并评估其数据安全保护能力与违约责任约束。", org))
	p.body("本章节内容需结合被评估单位提供的合同、合作协议与供应链清单进行人工核实与补充。" +
		"若评估范围内涉及重要数据委托处理或共同处理，应在报告中明确各方安全责任边界。")

	// 7 风险分析与评价
	p.pageBreak()
	addEditorNotePDF(p, r, "6")

	p.h1("7 风险分析与评价")
	p.body("风险等级按 GB/T 45577-2025 第 9.3 节定性矩阵评定（危害程度 5 级 × 发生可能性 3 级，" +
		"对应重大/高/中/低/轻微五级），乘积法得分（附录 D.3，R=σ×V）作为量化参考。" +
		"自动判定结果经评估员人工复核确认。")
	if len(r.Analysis) > 0 {
		p.pdfTable([]string{"序号", "风险名称", "危害程度", "发生可能性", "风险得分", "风险等级"},
			r.Analysis, []float64{12, 55, 22, 22, 20, 39})
	}
	if len(r.LevelCounts) > 0 {
		p.h2("7.1 风险分布")
		var distRows [][]string
		for _, lv := range standardLevelOrder {
			distRows = append(distRows, []string{lv, fmt.Sprintf("%d", r.LevelCounts[lv])})
		}
		p.pdfTable([]string{"标准风险等级", "风险数量"}, distRows, []float64{80, 90})
		p.barChart(r.LevelCounts)
	}

	// 8 处置建议
	p.pageBreak()
	addEditorNotePDF(p, r, "7")

	p.h1("8 风险处置建议")
	if len(r.Disposals) > 0 {
		p.pdfTable([]string{"风险", "处置措施", "责任人", "期限", "状态"}, r.Disposals,
			[]float64{30, 65, 27, 24, 24})
	} else {
		p.body("风险处置建议待录入。")
	}

	// 9 评估结论
	p.pageBreak()
	addEditorNotePDF(p, r, "8")

	p.h1("9 评估结论")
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
		p.body("本次评估未形成风险结论（风险识别与分析信息待录入），请在完成评估工作后重新生成报告。")
	} else {
		p.body(fmt.Sprintf("本次评估共识别数据安全风险 %d 项，其中 %s。", total, joinCN(parts)))
		if r.LevelCounts["重大"] > 0 || r.LevelCounts["高"] > 0 {
			p.body(fmt.Sprintf("评估发现%s风险共 %d 项，建议 %s 立即组织整改，并限期完成风险处置与复核验证。",
				levelPhrase(r.LevelCounts["重大"], r.LevelCounts["高"]),
				r.LevelCounts["重大"]+r.LevelCounts["高"], org))
		}
		p.body("评估结论为评估员基于报告期内取证材料与复核确认后的判定作出；" +
			"被评估方应结合整改计划持续跟踪风险处置情况。")
	}

	// 10 签字确认
	p.pageBreak()
	addEditorNotePDF(p, r, "9")

	p.h1("10 签字确认")
	p.body("被评估方（盖章）：")
	p.body("评估方（盖章）：")
	p.body("日期：　　　年　　月　　日")
	p.pdfTable([]string{"角色", "姓名", "签字", "日期"},
		[][]string{
			{"评估项目负责人", "", "", ""},
			{"数据安全负责人", "", "", ""},
			{"被评估方负责人", "", "", ""},
		}, []float64{45, 38, 45, 42})

	// 附录A/B
	p.pageBreak()
	p.h1("附录A 数据安全风险源清单")
	if len(r.RiskSources) > 0 {
		rows := make([][]string, 0, len(r.RiskSources))
		for i, s := range r.RiskSources {
			rows = append(rows, []string{fmt.Sprintf("%d", i+1), s})
		}
		p.pdfTable([]string{"序号", "风险源"}, rows, []float64{18, 152})
	} else {
		p.body("未收集到风险源清单。")
	}

	p.pageBreak()
	p.h1("附录B 数据安全风险清单")
	if len(r.Risks) > 0 {
		rows := make([][]string, 0, len(r.Risks))
		for _, row := range r.Risks {
			rows = append(rows, []string{row[0], row[3], riskLevelByIndex(r, row[0])})
		}
		p.pdfTable([]string{"序号", "风险名称（描述）", "等级"}, rows, []float64{16, 120, 34})
	} else {
		p.body("无风险清单。")
	}

	addEditorNotePDF(p, r, "10")

	return p.pdf.OutputFileAndClose(path)
}

// flowChart 数据流图矢量绘制（节点框 + 连线 + 标签；SimHei 中文已加载）。
func (p *reportPDF) flowChart(title string, nodes, edges [][]string) {
	if title != "" {
		p.body("数据流图：" + title)
	}
	if len(nodes) == 0 {
		return
	}
	const nodeW, nodeH = 46.0, 14.0
	margin, gap := 14.0, 12.0
	perRow := 3
	cols := len(nodes)
	if cols > perRow {
		cols = perRow
	}
	rowsN := (len(nodes) + perRow - 1) / perRow
	// 节点位置表
	pos := map[string][2]float64{}
	x0, y := margin, p.pdf.GetY()+6.0
	for i, n := range nodes {
		name := ""
		if len(n) > 0 {
			name = n[0]
		}
		row, col := i/perRow, i%perRow
		cx := x0 + float64(col)*(nodeW+gap)
		cy := y + float64(row)*(nodeH+gap*1.5)
		pos[name] = [2]float64{cx + nodeW/2, cy + nodeH/2}
	}
	// 连线（在框下层绘制）
	p.pdf.SetDrawColor(148, 163, 184)
	p.pdf.SetLineWidth(0.3)
	for _, e := range edges {
		if len(e) < 2 {
			continue
		}
		a, okA := pos[e[0]]
		b, okB := pos[e[1]]
		if !okA || !okB {
			continue
		}
		p.pdf.Line(a[0], a[1], b[0], b[1])
	}
	// 节点框 + 标签
	p.pdf.SetDrawColor(37, 99, 235)
	p.pdf.SetFillColor(239, 246, 255)
	p.pdf.SetTextColor(30, 41, 59)
	for i, n := range nodes {
		name := ""
		if len(n) > 0 {
			name = n[0]
		}
		row, col := i/perRow, i%perRow
		cx := x0 + float64(col)*(nodeW+gap)
		cy := y + float64(row)*(nodeH+gap*1.5)
		p.pdf.Rect(cx, cy, nodeW, nodeH, "FD")
		p.pdf.SetFont("SimHei", "", 8.5)
		label := name
		// 修复 P2：按字节截断 UTF-8 会切在 rune 中间产生乱码，改按 rune 截断
		if runes := []rune(label); len(runes) > 12 {
			label = string(runes[:12])
		}
		p.pdf.Text(cx+4, cy+nodeH/2+2.5, label)
	}
	p.pdf.Ln(float64(rowsN)*(nodeH+gap*1.5) + 6.0)
	// 边结构表
	if len(edges) > 0 {
		edgeRows := make([][]string, 0, len(edges))
		for _, e := range edges {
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
		p.pdfTable([]string{"源节点", "目标节点", "传输数据", "说明"}, edgeRows, []float64{34, 34, 40, 62})
	}
}

// addEditorNotePDF 章节末尾就地并入评估员补充说明（报告编辑能力）。
func addEditorNotePDF(p *reportPDF, r *AssessmentReport, ch string) {
	if txt, ok := r.EditorNotes[ch]; ok && txt != "" {
		p.h3("评估员补充说明（第 " + ch + " 章）")
		p.body(txt)
	}
}
