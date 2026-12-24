package services

// asset_svc.go —— 数据资产台账服务（对齐 Python data_asset_dialog：7 张台账
// CRUD + CSV 导出；报告第 3 章数据资产口径数据源）。

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"

	"dsra-go/repositories"
)

// AssetService 数据资产台账服务。
type AssetService struct {
	repo  *repositories.AssetRepo
	audit *AuditService
}

// assetKindNames 台账类型中文名（导出分段标题用）。
var assetKindNames = map[string]string{
	"structured":        "结构化数据资产",
	"unstructured":      "非结构化数据资产",
	"business_mapping":  "业务映射",
	"assignment":        "数据资产赋值",
	"processing_scene":  "数据处理场景",
	"flow":              "应用系统数据流向",
	"security_measures": "数据资产安全措施",
}

// ListRows 读取台账行。
func (s *AssetService) ListRows(projectID int64, kind string) ([]map[string]any, error) {
	return s.repo.ListAssetRows(projectID, kind)
}

// SaveRow 保存台账行（写审计）。
func (s *AssetService) SaveRow(userID, projectID int64, kind string, row map[string]any, ip string) (int64, error) {
	id, err := s.repo.SaveAssetRow(projectID, kind, row)
	if err != nil {
		return 0, err
	}
	s.audit.Log(userID, "保存", "数据资产台账",
		fmt.Sprintf("项目 %d %s 台账行 #%d 已保存", projectID, assetKindNames[kind], id), "成功", ip)
	return id, nil
}

// DeleteRow 删除台账行（写审计）。
func (s *AssetService) DeleteRow(userID, projectID int64, kind string, id int64, ip string) error {
	if err := s.repo.DeleteAssetRow(projectID, kind, id); err != nil {
		return err
	}
	s.audit.Log(userID, "删除", "数据资产台账",
		fmt.Sprintf("项目 %d %s 台账行 #%d 已删除", projectID, assetKindNames[kind], id), "成功", ip)
	return nil
}

// ExportCSV 导出全部台账 CSV（7 段，UTF-8 BOM，Excel 可直接打开；
// 对齐 Python data_asset_dialog "导出全部清单(Excel)" 的单文件替代口径）。
func (s *AssetService) ExportCSV(userID, projectID int64, outPath, ip string) (int, error) {
	data, err := s.repo.ExportAssetCSVData(projectID)
	if err != nil {
		return 0, err
	}
	order := []string{"structured", "unstructured", "business_mapping", "assignment",
		"processing_scene", "flow", "security_measures"}

	total := 0
	f, err := os.Create(outPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := f.WriteString("\ufeff"); err != nil {
		return 0, err
	}
	w := csv.NewWriter(f)

	for _, kind := range order {
		rows := data[kind]
		name := assetKindNames[kind]
		if err := w.Write([]string{"# " + name}); err != nil {
			return 0, err
		}
		if len(rows) == 0 {
			if err := w.Write([]string{"（无记录）"}); err != nil {
				return 0, err
			}
			if err := w.Write([]string{}); err != nil {
				return 0, err
			}
			continue
		}
		// 表头（按第一行列序）
		header := make([]string, 0, len(rows[0]))
		header = append(header, "id")
		for c := range rows[0] {
			if c != "id" {
				header = append(header, c)
			}
		}
		if err := w.Write(header); err != nil {
			return 0, err
		}
		for _, row := range rows {
			line := make([]string, 0, len(header))
			for _, c := range header {
				v := ""
				if row[c] != nil {
					if sv, ok := row[c].(string); ok {
						v = sv
					} else {
						v = fmt.Sprintf("%v", row[c])
					}
				}
				line = append(line, csvSanitize(v))
			}
			if err := w.Write(line); err != nil {
				return 0, err
			}
		}
		total += len(rows)
		w.Write([]string{})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return 0, err
	}

	s.audit.Log(userID, "导出", "数据资产台账",
		fmt.Sprintf("项目 %d 导出台账 %d 行（7 段，%s）", projectID, total, filepath.Base(outPath)), "成功", ip)
	return total, nil
}

// ExportKindData 导出单类资产台账数据（中文表头 CSV）。
func (s *AssetService) ExportKindData(userID, projectID int64, kind, outPath, ip string) (int, error) {
	def, err := GetIOKindDef(kind)
	if err != nil {
		return 0, err
	}
	rows, err := s.repo.ListAssetRows(projectID, kind)
	if err != nil {
		return 0, err
	}
	headers := make([]string, 0, len(def.Cols))
	for _, c := range def.Cols {
		headers = append(headers, c.Label)
	}
	csvRows := [][]string{headers}
	for _, row := range rows {
		line := make([]string, 0, len(headers))
		for _, c := range def.Cols {
			line = append(line, csvSanitize(strAny(row[c.Key])))
		}
		csvRows = append(csvRows, line)
	}
	if err := writeCSV(outPath, csvRows); err != nil {
		return 0, err
	}
	s.audit.Log(userID, "导出", "数据资产台账",
		fmt.Sprintf("项目 %d %s 导出 %d 条（%s）", projectID, def.Name, len(rows), filepath.Base(outPath)), "成功", ip)
	return len(rows), nil
}
