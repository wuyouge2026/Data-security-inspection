package services

// interview_level_xlsx_test.go —— xlsx 提纲/核查清单导出-导回往返验证（用户需求项）：
// 导出判定列为空 + 数据验证下拉存在 → 模拟填写判定 → xlsx 导回判定生效。

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/xuri/excelize/v2"
)

func TestOutlineChecklistXlsxRoundtrip(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "xlsx 提纲往返验证项目")

	// 1) 导出提纲 xlsx（判定列应为空 + 数据验证存在）
	out := filepath.Join(t.TempDir(), "企业层面访谈提纲.xlsx")
	n, err := svc.Interviews.ExportEnterpriseOutlineXlsx(admin.ID, pid, out, "")
	if err != nil {
		t.Fatalf("export xlsx: %v", err)
	}
	if n < 40 {
		t.Fatalf("outline rows = %d (want >=40 企业层面)", n)
	}
	xf, err := excelize.OpenFile(out)
	if err != nil {
		t.Fatalf("open xlsx: %v", err)
	}
	defer xf.Close()
	rows, _ := xf.GetRows("企业层面访谈提纲")
	if len(rows) != n+1 {
		t.Fatalf("xlsx rows = %d (want %d)", len(rows), n+1)
	}
	// 判定列（第 7 列）全空
	for i, row := range rows[1:] {
		if len(row) >= 7 && strings.TrimSpace(row[6]) != "" {
			t.Fatalf("第 %d 行判定列非空: %q", i+2, row[6])
		}
	}
	// 数据验证下拉存在且含四选项
	dvs, dvsErr := xf.GetDataValidations("企业层面访谈提纲")
	if dvsErr != nil {
		t.Fatalf("读取数据验证失败: %v", dvsErr)
	}
	if len(dvs) == 0 {
		t.Fatal("数据验证下拉缺失")
	}
	found := false
	for _, dv := range dvs {
		if strings.Contains(dv.Formula1, "部分符合") {
			found = true
		}
	}
	if !found {
		t.Fatal("下拉选项缺 部分符合")
	}
	xf.Close()

	// 2) 模拟填写判定 → xlsx 导回判定生效
	xf2, _ := excelize.OpenFile(out)
	for i := 2; i <= 4; i++ {
		cell, _ := excelize.CoordinatesToCellName(7, i)
		_ = xf2.SetCellValue("企业层面访谈提纲", cell, []string{"符合", "部分符合", "不符合"}[i-2])
	}
	filled := filepath.Join(t.TempDir(), "filled_outline.xlsx")
	_ = xf2.SaveAs(filled)
	xf2.Close()

	imported, skipped, warnings, err := svc.Interviews.ImportWorksheet(admin.ID, pid, filled, "")
	if err != nil {
		t.Fatalf("import xlsx: %v", err)
	}
	if imported != 3 || skipped != 0 || len(warnings) != 0 {
		t.Fatalf("imported=%d skipped=%d warnings=%v", imported, skipped, warnings)
	}

	// 3) 判定随导入生效（ItemID 反查）
	items, _ := svc.Interviews.ListItemsAll()
	idToCode := map[int64]string{}
	for _, it := range items {
		idToCode[it.ID] = it.ItemCode
	}
	results, _ := svc.Interviews.ListResultsForProject(pid)
	got := map[string]string{}
	for _, r := range results {
		if code, ok := idToCode[r.ItemID]; ok {
			got[code] = r.Result
		}
	}
	for i, want := range []string{"符合", "部分符合", "不符合"} {
		if got[items[i].ItemCode] != want {
			t.Fatalf("题号 %s 判定 = %q (want %q)", items[i].ItemCode, got[items[i].ItemCode], want)
		}
	}

	// 4) 核查清单导出（同口径）
	n2, err := svc.Interviews.ExportSystemChecklistXlsx(admin.ID, pid, filepath.Join(t.TempDir(), "系统层面核查清单.xlsx"), "")
	if err != nil || n2 < 40 {
		t.Fatalf("checklist xlsx: n=%d err=%v", n2, err)
	}
	_ = strings.TrimSpace("")
}
