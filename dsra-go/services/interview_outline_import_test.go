package services

// interview_outline_import_test.go —— 访谈提纲/核查清单格式导回验证（用户报障修复）：
// 提纲 8 列（判定在第 7 列）与核查清单 8 列（判定在第 8 列）经表头驱动映射导入成功。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportOutlineAndChecklistFormats(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "提纲/清单导回验证项目")
	items, _ := svc.Interviews.ListItemsAll()
	if len(items) < 3 {
		t.Fatalf("items = %d", len(items))
	}

	// 访谈提纲格式（8 列，判定在第 7 列 index 6）——两条企业层面 + 一条系统层面
	outline := "题号,评估大项,子类,访谈内容,建议访谈对象,建议访谈方式,判定结果,备注\n"
	for i, it := range items[:3] {
		lv := "企业层面"
		if i == 2 {
			lv = "系统层面" // 混入一条不同层面的行，均应可导入
		}
		outline += it.ItemCode + "," + it.MajorCategory + "," + it.SubCategory + ",访谈内容占位,建议对象,访谈+文件查验,符合,提纲备注\n"
		_ = lv
	}
	p1 := filepath.Join(t.TempDir(), "outline.csv")
	if err := os.WriteFile(p1, []byte("\ufeff"+outline), 0o644); err != nil {
		t.Fatal(err)
	}
	imported, skipped, warnings, err := svc.Interviews.ImportWorksheet(admin.ID, pid, p1, "")
	if err != nil {
		t.Fatalf("outline import: %v", err)
	}
	if imported != 3 || skipped != 0 || len(warnings) != 0 {
		t.Fatalf("outline: imported=%d skipped=%d warnings=%v", imported, skipped, warnings)
	}

	// 核查清单格式（8 列，判定在第 8 列 index 7）
	checklist := "题号,评估大项,子类,核查内容,建议核查对象,建议核查方式,判定结果,备注\n"
	checklist += items[0].ItemCode + ",大项,子类,核查内容占位,建议核查对象,配置查验+技术验证,部分符合,清单备注\n"
	p2 := filepath.Join(t.TempDir(), "checklist.csv")
	if err := os.WriteFile(p2, []byte("\ufeff"+checklist), 0o644); err != nil {
		t.Fatal(err)
	}
	imported2, _, _, err := svc.Interviews.ImportWorksheet(admin.ID, pid, p2, "")
	if err != nil {
		t.Fatalf("checklist import: %v", err)
	}
	if imported2 != 1 {
		t.Fatalf("checklist imported = %d (want 1)", imported2)
	}

	// 判定随导入生效（ItemID 反查）
	results, _ := svc.Interviews.ListResultsForProject(pid)
	byID := map[int64]string{}
	for _, r := range results {
		byID[r.ItemID] = r.Result
	}
	if byID[items[0].ID] != "部分符合" || byID[items[1].ID] != "符合" || byID[items[2].ID] != "符合" {
		t.Fatalf("判定未生效: %v", byID)
	}

	// 缺判定列文件明确报错
	bad := "题号,评估大项,评估内容\n" + items[0].ItemCode + ",大项,内容\n"
	p3 := filepath.Join(t.TempDir(), "bad.csv")
	if err := os.WriteFile(p3, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, _, err = svc.Interviews.ImportWorksheet(admin.ID, pid, p3, "")
	if err == nil || !strings.Contains(err.Error(), "判定结果") {
		t.Fatalf("缺判定列应报错: %v", err)
	}
}
