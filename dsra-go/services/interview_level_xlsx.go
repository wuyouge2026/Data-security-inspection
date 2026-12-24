package services

// interview_level_xlsx.go —— 访谈提纲/核查清单 xlsx 导出（用户需求项：判定结果默认为空 +
// 下拉可选）。CSV 无数据验证能力，改用 excelize 生成 xlsx：
//   - 判定列空白（现场工作底稿，由访谈对象/系统管理员填写）
//   - 判定列加数据验证下拉（符合/部分符合/不符合/不适用）
//   - 表头加粗
// 填写后经 ImportWorksheet 导回（已支持 xlsx 表头驱动映射）。

import (
	"fmt"

	"github.com/xuri/excelize/v2"
)

const interviewResultList = "符合,部分符合,不符合,不适用"

// writeOutlineXlsx 通用 xlsx 写入（提纲/核查清单共用）。
// rows 每行为 [题号, 大项, 子类, 内容, 建议对象, 建议方式, 判定(空), 备注]。
func writeOutlineXlsx(outPath, sheet string, header []string, rows [][]string, resultCol string) (int, error) {
	f := excelize.NewFile()
	defer f.Close()
	if _, err := f.NewSheet(sheet); err != nil {
		return 0, err
	}
	f.DeleteSheet("Sheet1")
	// 表头（加粗）
	boldStyle, _ := f.NewStyle(&excelize.Style{
		Font: &excelize.Font{Bold: true},
		Fill: excelize.Fill{Type: "pattern", Color: []string{"#EFF3FF"}, Pattern: 1},
	})
	for ci, h := range header {
		cell, _ := excelize.CoordinatesToCellName(ci+1, 1)
		if err := f.SetCellValue(sheet, cell, h); err != nil {
			return 0, err
		}
		colName, _ := excelize.ColumnNumberToName(ci + 1)
		_ = f.SetColWidth(sheet, colName, colName, 14)
	}
	cell00, _ := excelize.CoordinatesToCellName(1, 1)
	_ = f.SetCellStyle(sheet, cell00, cell00, boldStyle)

	// 数据行（判定列固定空白——现场填写）
	for ri, row := range rows {
		for ci, v := range row {
			cell, _ := excelize.CoordinatesToCellName(ci+1, ri+2)
			if err := f.SetCellValue(sheet, cell, v); err != nil {
				return 0, err
			}
		}
	}

	// 判定列数据验证下拉（第 2 行到最后数据行）
	if n := len(rows); n > 0 {
		colIdx := -1
		for ci, h := range header {
			if h == resultCol {
				colIdx = ci + 1
				break
			}
		}
		if colIdx > 0 {
			colName, _ := excelize.ColumnNumberToName(colIdx)
			dv := excelize.NewDataValidation(true)
			dv.SetSqref(fmt.Sprintf("%s2:%s%d", colName, colName, n+1))
			dv.SetDropList([]string{"符合", "部分符合", "不符合", "不适用"})
			if err := f.AddDataValidation(sheet, dv); err != nil {
				return 0, err
			}
		}
	}
	if err := f.SaveAs(outPath); err != nil {
		return 0, err
	}
	return len(rows), nil
}

// ExportEnterpriseOutlineXlsx 企业层面访谈提纲（xlsx + 判定下拉 + 判定默认空白）。
func (s *InterviewService) ExportEnterpriseOutlineXlsx(userID, projectID int64, outPath, ip string) (int, error) {
	items, err := s.repo.ListItems("")
	if err != nil {
		return 0, err
	}
	var rows [][]string
	for _, it := range items {
		lv, _ := InterviewLevel(it.ItemCode, it.Content)
		if lv != "企业层面" {
			continue
		}
		advisor, method := interviewAdvisor(lv, it.Content)
		rows = append(rows, []string{
			it.ItemCode, it.MajorCategory, it.SubCategory, it.Content,
			advisor, method, "", "",
		})
	}
	header := []string{"题号", "评估大项", "子类", "访谈内容", "建议访谈对象", "建议访谈方式", "判定结果", "备注"}
	n, err := writeOutlineXlsx(outPath, "企业层面访谈提纲", header, rows, "判定结果")
	if err != nil {
		return 0, err
	}
	s.audit.Log(userID, "导出", "调研访谈",
		fmt.Sprintf("项目 %d 导出企业层面访谈提纲 %d 条（xlsx+判定下拉，%s）", projectID, n, outPath), "成功", ip)
	return n, nil
}

// ExportSystemChecklistXlsx 系统层面核查清单（xlsx + 判定下拉 + 判定默认空白）。
func (s *InterviewService) ExportSystemChecklistXlsx(userID, projectID int64, outPath, ip string) (int, error) {
	items, err := s.repo.ListItems("")
	if err != nil {
		return 0, err
	}
	var rows [][]string
	for _, it := range items {
		lv, _ := InterviewLevel(it.ItemCode, it.Content)
		if lv != "系统层面" {
			continue
		}
		advisor, method := interviewAdvisor(lv, it.Content)
		rows = append(rows, []string{
			it.ItemCode, it.MajorCategory, it.SubCategory, it.Content,
			advisor, method, "", "",
		})
	}
	header := []string{"题号", "评估大项", "子类", "核查内容", "建议核查对象", "建议核查方式", "判定结果", "备注"}
	n, err := writeOutlineXlsx(outPath, "系统层面核查清单", header, rows, "判定结果")
	if err != nil {
		return 0, err
	}
	s.audit.Log(userID, "导出", "调研访谈",
		fmt.Sprintf("项目 %d 导出系统层面核查清单 %d 条（xlsx+判定下拉，%s）", projectID, n, outPath), "成功", ip)
	return n, nil
}
