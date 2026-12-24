package services

// survey_io_test.go —— 调研问卷/资产台账 模板导出、数据导出、CSV 导入往返回归。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSurveyTemplateAndImportRoundtrip(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "问卷导入导出项目")

	dir := t.TempDir()
	// ① 空白模板
	tpl := filepath.Join(dir, "tpl.csv")
	if _, err := svc.Surveys.ExportSurveyTemplate(admin.ID, pid, "business_system", tpl, ""); err != nil {
		t.Fatal(err)
	}
	raw := readFileString(t, tpl)
	if !strings.Contains(raw, "系统名称") || !strings.Contains(raw, "用户规模") {
		t.Errorf("template headers missing: %s", raw)
	}
	// 模板含 5 行【示例】样例（AC：模板预填样例）
	if !strings.Contains(raw, "【示例】生产业务系统") {
		t.Errorf("template sample rows missing: %s", raw)
	}
	if strings.Count(raw, "【示例】") < 5 {
		t.Errorf("template should contain 5 sample rows: %s", raw)
	}

	// ② 线下填写后的 CSV 导入（含一行必填缺失 → 失败行）
	imp := filepath.Join(dir, "fill.csv")
	_ = os.WriteFile(imp, []byte(
		"系统名称,描述,数据类型,用户规模\n"+
			"核心系统,生产系统,个人信息,10万\n"+
			",缺名称行,,\n"+
			"边缘系统,描述2,日志,1000\n"), 0o600)
	okCount, failLines, err := svc.Surveys.ImportCSV(admin.ID, pid, "business_system", imp, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if okCount != 2 || failLines == nil || len(failLines) != 1 {
		t.Fatalf("import ok=%d fail=%d (%v)", okCount, len(failLines), failLines)
	}
	if !strings.Contains(failLines[0], "系统名称为必填项") {
		t.Errorf("fail detail = %v", failLines)
	}

	// ③ 数据导出（应含导入的 2 条）
	exp := filepath.Join(dir, "data.csv")
	n, err := svc.Surveys.ExportSurveyData(admin.ID, pid, "business_system", exp, "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("export rows = %d, want 2", n)
	}
	out := readFileString(t, exp)
	if !strings.Contains(out, "核心系统") || !strings.Contains(out, "边缘系统") {
		t.Errorf("export content missing: %s", out)
	}
}

func TestAssetKindImportExport(t *testing.T) {
	// （模板含样例的断言在 TestAssetTemplateSamples）
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "资产导入导出项目")

	dir := t.TempDir()
	tpl := filepath.Join(dir, "tpl.csv")
	if _, err := svc.Assets.ExportAssetTemplate(admin.ID, pid, "structured", tpl, ""); err != nil {
		t.Fatal(err)
	}
	imp := filepath.Join(dir, "rows.csv")
	_ = os.WriteFile(imp, []byte(
		"应用系统,数据库,表,字段\n核心系统,mysql,user,phone\n核心系统,mysql,user,email\n"), 0o600)
	okCount, failLines, err := svc.Assets.ImportAssetCSV(admin.ID, pid, "structured", imp, "")
	if err != nil {
		t.Fatal(err)
	}
	if okCount != 2 || len(failLines) != 0 {
		t.Fatalf("import ok=%d fail=%d", okCount, len(failLines))
	}
	// 单类导出验证
	exp := filepath.Join(dir, "out.csv")
	n, err := svc.Assets.ExportKindData(admin.ID, pid, "structured", exp, "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("rows = %d, want 2", n)
	}
	out := readFileString(t, exp)
	if !strings.Contains(out, "user") || !strings.Contains(out, "email") {
		t.Errorf("export content missing: %s", out)
	}
}
