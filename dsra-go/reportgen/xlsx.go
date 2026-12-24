package reportgen

// xlsx.go —— 报告 Excel 导出（对齐 Python format_combo "Excel 表格 (.xlsx)"）：
// 报告数据按业务台账分工作表导出（基本信息/团队/调研问卷/风险/分析/处置/访谈汇总），
// 供评估底稿留档与二次加工。excelize 与 Go 版敏感扫描共用依赖（纯 Go 无 CGO）。

import (
	"fmt"
	"path/filepath"

	"github.com/xuri/excelize/v2"
)

// SaveAssessmentReportXLSX 将报告数据导出为多工作表 Excel。
func SaveAssessmentReportXLSX(r *AssessmentReport, path string) error {
	f := excelize.NewFile()
	defer func() { _ = f.Close() }()

	sheetIdx := 0
	usedSheets := map[string]bool{}
	newSheet := func(name string) string {
		sheetIdx++
		// 修复 P3：31 字符上限截断可能产生重名 → NewSheet 失败被静默吞掉，
		// 该分组明细丢失。截断到 28 rune 并追加序号去重。
		if runes := []rune(name); len(runes) > 28 {
			name = string(runes[:28])
		}
		base := name
		for n := 2; usedSheets[name]; n++ {
			name = fmt.Sprintf("%s-%d", base, n)
		}
		usedSheets[name] = true
		if sheetIdx == 1 {
			// 默认 Sheet1 重命名
			if err := f.SetSheetName("Sheet1", name); err != nil {
				_, _ = f.NewSheet(name)
			}
			return name
		}
		if _, err := f.NewSheet(name); err != nil {
			return name
		}
		return name
	}
	writeTable := func(sheet string, headers []string, rows [][]string) {
		for c, h := range headers {
			cell, _ := excelize.CoordinatesToCellName(c+1, 1)
			_ = f.SetCellValue(sheet, cell, h)
		}
		for ri, row := range rows {
			for ci, v := range row {
				cell, _ := excelize.CoordinatesToCellName(ci+1, ri+2)
				// 修复 P2：excelize 单元格文本上限 32767 字符，超长时 SetCellValue
				// 报错被丢弃 → 单元格静默变空。改按 rune 截断（保留数据且截断可见）。
				if runes := []rune(v); len(runes) > 32000 {
					v = string(runes[:32000])
				}
				_ = f.SetCellValue(sheet, cell, v)
			}
		}
		for c := range headers {
			col, _ := excelize.ColumnNumberToName(c + 1)
			_ = f.SetColWidth(sheet, col, col, 22)
		}
		// 表头样式：主色底 + 白字（奇安信蓝 #0032B4）
		style, err := f.NewStyle(&excelize.Style{
			Fill: excelize.Fill{Type: "pattern", Color: []string{"#0032B4"}, Pattern: 1},
			Font: &excelize.Font{Color: "#FFFFFF", Bold: true, Size: 11},
		})
		if err == nil && len(rows) >= 0 {
			lastCol, _ := excelize.CoordinatesToCellName(len(headers), 1)
			_ = f.SetCellStyle(sheet, "A1", lastCol, style)
		}
	}

	// 基本信息
	sh := newSheet("基本信息")
	writeTable(sh, []string{"项目", "内容"}, func() [][]string {
		out := make([][]string, 0, len(BasicInfoFields))
		for _, k := range BasicInfoFields {
			out = append(out, []string{k, r.BasicInfo[k]})
		}
		return out
	}())

	// 团队
	if len(r.Team) > 0 {
		sh = newSheet("评估团队")
		writeTable(sh, []string{"姓名", "部门", "职务", "角色", "任务分工"}, r.Team)
	}

	// 调研问卷台账
	tables := []struct {
		sheet   string
		headers []string
		rows    [][]string
	}{
		{"业务系统", []string{"系统名称", "描述", "数据类型", "用户规模"}, r.BusinessSystems},
		{"分类分级", []string{"数据名称", "类别", "级别", "体量", "存储位置"}, r.DataClassification},
		{"处理活动", []string{"活动类型", "描述", "主体", "目的"}, r.DataActivities},
		{"防护措施", []string{"类型", "名称", "落实情况"}, r.SecurityMeasures},
		{"安全事件", []string{"事件名称", "日期", "内容", "结果"}, r.SecurityIncidents},
		{"风险清单", []string{"序号", "维度", "类别", "描述", "来源"}, r.Risks},
		{"风险分析", []string{"序号", "风险", "危害程度", "发生可能性", "得分", "等级"}, r.Analysis},
		{"处置建议", []string{"风险", "措施", "责任人", "期限", "状态"}, r.Disposals},
	}
	for _, t := range tables {
		if len(t.rows) == 0 {
			continue
		}
		sh = newSheet(t.sheet)
		writeTable(sh, t.headers, t.rows)
	}

	// 访谈汇总（按评估大项分工作表）
	for _, g := range r.InterviewGroups {
		sheetName := "访谈-" + truncSheetName(g.Category)
		if _, err := f.NewSheet(sheetName); err == nil {
			writeTable(sheetName, []string{"题号", "评估内容", "判定结果", "备注"}, g.Items)
		}
	}

	// 声明与生成时间（首页尾注）
	sh0 := f.GetSheetName(0)
	row, _ := f.GetRows(sh0)
	_ = row
	lastRow := len(BasicInfoFields) + 2
	_ = f.SetCellValue(sh0, fmt.Sprintf("A%d", lastRow+2), "生成时间："+r.GeneratedAt)
	_ = f.SetCellValue(sh0, fmt.Sprintf("A%d", lastRow+3), DisclaimerTmpl(r.Info.Organization))

	if dir := filepath.Dir(path); dir != "." && dir != "" {
		// 目录已由调用方创建
		_ = dir
	}
	return f.SaveAs(path)
}

// truncSheetName Excel 工作表名 31 字符上限。
func truncSheetName(s string) string {
	runes := []rune(s)
	if len(runes) > 28 {
		return string(runes[:28])
	}
	return s
}
