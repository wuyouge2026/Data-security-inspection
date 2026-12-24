package layera

// sensitive_xlsx_test.go —— Excel 样本扫描补齐（P2）回归：excelize 生成样本 →
// 流式行扫描命中规则（与 Python openpyxl 口径一致）。

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/xuri/excelize/v2"
)

func TestScanFileXlsx(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sample.xlsx")

	// 构造含身份证号（校验位合法样本）与普通行的 Excel
	f := excelize.NewFile()
	sheet := f.GetSheetName(0)
	rows := [][]any{
		{"姓名", "证件号", "备注"},
		{"张三", "11010519491231002X", "合法校验位样本"},
		{"李四", "无敏感内容", "普通行"},
	}
	for i, row := range rows {
		cell, _ := excelize.CoordinatesToCellName(1, i+1)
		if err := f.SetSheetRow(sheet, cell, &row); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.SaveAs(p); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(p) }()

	rulesDir := filepath.Join("..", "..", "..", "rules")
	res, err := ScanFile(p, rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	if res.FileError != "" {
		t.Fatalf("xlsx scan should not degrade now, FileError = %q", res.FileError)
	}
	found := false
	for _, o := range res.Outcomes {
		if o.PatternID == "SENS-IDCARD" && o.Hits >= 1 {
			found = true
			if o.FirstLine != 2 {
				t.Errorf("first line = %d, want 2（数据行）", o.FirstLine)
			}
		}
	}
	if !found {
		t.Errorf("SENS-IDCARD hit missing in xlsx: %+v", res.Outcomes)
	}
}

func TestScanFileXlsxMultiSheet(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "multi.xlsx")
	f := excelize.NewFile()
	s1 := f.GetSheetName(0)
	_ = f.SetCellValue(s1, "A1", "手机号 13800138000")
	if _, err := f.NewSheet("Sheet2"); err != nil {
		t.Fatal(err)
	}
	_ = f.SetCellValue("Sheet2", "A1", "身份证 11010519491231002X")
	if err := f.SaveAs(p); err != nil {
		t.Fatal(err)
	}
	rulesDir := filepath.Join("..", "..", "..", "rules")
	res, err := ScanFile(p, rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	// 两个工作表都应被扫描（手机号 + 身份证命中不同规则）
	ids := map[string]bool{}
	for _, o := range res.Outcomes {
		if o.Hits > 0 {
			ids[o.PatternID] = true
		}
	}
	if !ids["SENS-IDCARD"] {
		t.Errorf("second sheet not scanned: %+v", res.Outcomes)
	}
}
