package services

// matrix.go —— 通信矩阵与快照对比导出（CSV，Excel 可直接打开；对齐
// Python comm_matrix.py / snapshot_compare.py 的输出语义）。

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"

	"dsra-go/repositories"
)

// MatrixService 矩阵与对比服务。
type MatrixService struct {
	repo  *repositories.MatrixRepo
	audit *AuditService
}

// csvSanitize CSV 公式注入防护（= + - @ 开头或含 \t \r 的单元格前置单引号）。
// 防护对象：Excel/LibreOffice 打开导出文件时将单元格求值为公式（DDE/外链）。
func csvSanitize(v string) string {
	if v == "" {
		return ""
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

// writeCSV 写出 CSV 文件（UTF-8 BOM，Excel 中文兼容）。
func writeCSV(path string, rows [][]string) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteString("\ufeff"); err != nil {
		return err
	}
	w := csv.NewWriter(f)
	for _, row := range rows {
		safe := make([]string, len(row))
		for i, v := range row {
			safe[i] = csvSanitize(v)
		}
		if err := w.Write(safe); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

// ExportCommMatrix 导出通信矩阵 CSV（网络服务段 + 数据资产段）。
func (s *MatrixService) ExportCommMatrix(userID, projectID int64, outPath, ip string) (int, error) {
	m, err := s.repo.BuildCommMatrix(projectID)
	if err != nil {
		return 0, err
	}
	rows := [][]string{
		{"# 通信矩阵（GB/T 45577 3-1 资产识别 / 3-3 网络与通信）"},
		{"段", "主机/资产", "端口", "服务", "版本", "类别", "来源导入", "复核状态"},
	}
	for _, r := range m.NetworkRows {
		rows = append(rows, []string{"网络服务", r.Host, r.Port, r.Service, r.Version, r.Category, r.Source, r.ReviewStatus})
	}
	rows = append(rows, []string{}, []string{"# 数据资产矩阵（应用系统 × 数据库 × 表 × 字段）"})
	rows = append(rows, []string{"段", "应用系统", "数据库", "表", "字段", "字段描述", "数据量"})
	for _, r := range m.AssetRows {
		rows = append(rows, []string{"数据资产", r.AppSystem, r.DatabaseName, r.TableName, r.FieldName, r.FieldDesc, r.DataVolume})
	}
	if err := writeCSV(outPath, rows); err != nil {
		return 0, err
	}
	total := len(m.NetworkRows) + len(m.AssetRows)
	if s.audit != nil {
		s.audit.Log(userID, "导出", "通信矩阵",
			fmt.Sprintf("项目 %d 导出通信矩阵：%d 网络服务行 + %d 资产行（%s）",
				projectID, len(m.NetworkRows), len(m.AssetRows), filepath.Base(outPath)),
			"成功", ip)
	}
	return total, nil
}

// ExportSnapshotDiff 两次证据导入的基线对比 CSV（新增/删除/变更分段）。
func (s *MatrixService) ExportSnapshotDiff(userID, projectID, importA, importB int64, outPath, ip string) (string, error) {
	rep, err := s.repo.SnapshotDiff(projectID, importA, importB)
	if err != nil {
		return "", err
	}
	rows := [][]string{
		{"# 评估基线对比（记录级差异）"},
		{"概览", rep.Summary},
		{},
		{"差异", "规则", "目标", "摘要", "旧值", "新值"},
	}
	for _, r := range rep.Added {
		rows = append(rows, []string{"新增", r.RuleID, r.Target, r.Summary, "", ""})
	}
	for _, r := range rep.Changed {
		rows = append(rows, []string{"变更", r.RuleID, r.Target, r.Summary, r.OldValue, r.NewValue})
	}
	for _, r := range rep.Removed {
		rows = append(rows, []string{"删除", r.RuleID, r.Target, r.Summary, "", ""})
	}
	if err := writeCSV(outPath, rows); err != nil {
		return "", err
	}
	if s.audit != nil {
		s.audit.Log(userID, "导出", "基线对比",
			fmt.Sprintf("项目 %d 对比导入 %d→%d：%s", projectID, importA, importB, rep.Summary),
			"成功", ip)
	}
	return rep.Summary, nil
}

