package services

// parity_1to1_test.go —— 1:1 对齐补齐项回归：基础信息 16 字段更新 /
// 调研问卷五类 CRUD / 数据资产台账 CRUD / 评估底稿导出。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dsra-go/models"
)

func TestUpdateProjectBasicInfo(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "主体信息项目")

	p := &models.Project{ID: pid, Name: "主体信息项目", Organization: "测试单位有限公司",
		OrganizationCode: "91110000XXXXXXXXXX", OrganizationType: "国有企业", Industry: "金融",
		Address: "北京市海淀区", ContactPerson: "张三", ContactPhone: "13800000000",
		DataSecurityOfficer: "李数据", PersonalInfoOfficer: "王个信",
		OperatingRegion: "华北", ForeignCapital: false,
		AssessmentStartDate: "2026-01-01", AssessmentEndDate: "2026-12-31",
		AssessmentScope: "核心业务系统与数据中台", AssessmentType: "第三方评估",
		InvolvesImportantData: true, InvolvesPersonalInfo: true,
	}
	if err := svc.Projects.UpdateBasicInfo(admin.ID, p, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	got, err := svc.Projects.Get(pid)
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]struct{ got, want string }{
		"organization_code":    {got.OrganizationCode, "91110000XXXXXXXXXX"},
		"organization_type":    {got.OrganizationType, "国有企业"},
		"industry":             {got.Industry, "金融"},
		"contact_person":       {got.ContactPerson, "张三"},
		"data_security_officer": {got.DataSecurityOfficer, "李数据"},
		"personal_info_officer": {got.PersonalInfoOfficer, "王个信"},
		"assessment_type":      {got.AssessmentType, "第三方评估"},
		"assessment_scope":     {got.AssessmentScope, "核心业务系统与数据中台"},
	}
	for k, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", k, c.got, c.want)
		}
	}
	if !got.InvolvesImportantData || !got.InvolvesPersonalInfo || got.ForeignCapital {
		t.Errorf("flags = %+v", got)
	}
}

func TestSurveyCRUDAll(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "调研问卷项目")

	// 新增五类
	id1, err := svc.Surveys.SaveRecord(admin.ID, pid, "business_system", 		map[string]any{"name": "数据中台", "description": "核心系统", "data_types": "个人信息", "user_scale": "10万"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Surveys.SaveRecord(admin.ID, pid, "data_classification", 		map[string]any{"data_name": "客户信息", "data_level": "重要"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Surveys.SaveRecord(admin.ID, pid, "data_activity", 		map[string]any{"activity_type": "收集"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Surveys.SaveRecord(admin.ID, pid, "security_measure", 		map[string]any{"measure_name": "加密存储", "measure_type": "技术"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Surveys.SaveRecord(admin.ID, pid, "security_incident", 		map[string]any{"incident_name": "测试事件"}, ""); err != nil {
		t.Fatal(err)
	}

	// 聚合读取
	data, err := svc.Surveys.GetAll(pid)
	if err != nil {
		t.Fatal(err)
	}
	if bs, ok := data["business_systems"].([]*models.BusinessSystem); !ok || len(bs) != 1 || bs[0].Name != "数据中台" {
		t.Errorf("business_systems = %+v", data["business_systems"])
	}

	// 更新（ID>0）
	if _, err := svc.Surveys.SaveRecord(admin.ID, pid, "business_system", 		map[string]any{"id": float64(id1), "name": "数据中台V2"}, ""); err != nil {
		t.Fatal(err)
	}
	data2, _ := svc.Surveys.GetAll(pid)
	bs2 := data2["business_systems"].([]*models.BusinessSystem)
	if len(bs2) != 1 || bs2[0].Name != "数据中台V2" {
		t.Errorf("update failed: %+v", bs2)
	}

	// 必填校验
	if _, err := svc.Surveys.SaveRecord(admin.ID, pid, "business_system", 		map[string]any{"description": "无名"}, ""); err == nil {
		t.Error("missing name should fail")
	}

	// 删除
	if err := svc.Surveys.DeleteRecord(admin.ID, pid, "business_system", id1, ""); err != nil {
		t.Fatal(err)
	}
	data3, _ := svc.Surveys.GetAll(pid)
	if bs3 := data3["business_systems"].([]*models.BusinessSystem); len(bs3) != 0 {
		t.Errorf("after delete: %+v", bs3)
	}
}

func TestAssetRowsCRUDAndExport(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "资产台账项目")

	// structured 新增 + 更新
	id1, err := svc.Assets.SaveRow(admin.ID, pid, "structured",
		map[string]any{"app_system": "核心系统", "database_name": "mysql", "table_name": "user", "field_name": "phone"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Assets.SaveRow(admin.ID, pid, "structured",
		map[string]any{"id": float64(id1), "app_system": "核心系统V2", "database_name": "mysql",
			"table_name": "user", "field_name": "phone_masked"}, ""); err != nil {
		t.Fatal(err)
	}
	rows, err := svc.Assets.ListRows(pid, "structured")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0]["app_system"] != "核心系统V2" || rows[0]["database_name"] != "mysql" {
		t.Errorf("rows = %+v", rows)
	}

	// 其余类型各插一条
	for _, kind := range []string{"unstructured", "business_mapping", "assignment", "processing_scene", "flow", "security_measures"} {
		if _, err := svc.Assets.SaveRow(admin.ID, pid, kind,
			map[string]any{"field_name": "x", "file_name": "x", "data_name": "x", "measure_name": "x",
				"business_activity": "x", "data_source": "a", "data_destination": "b"}, ""); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}

	// 导出 CSV（7 段）
	out := filepath.Join(t.TempDir(), "assets.csv")
	n, err := svc.Assets.ExportCSV(admin.ID, pid, out, "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 7 {
		t.Errorf("export rows = %d, want 7", n)
	}
	raw := readFileString(t, out)
	for _, want := range []string{"# 结构化数据资产", "# 数据资产安全措施", "核心系统V2"} {
		if !strings.Contains(raw, want) {
			t.Errorf("csv missing %q", want)
		}
	}

	// 删除
	if err := svc.Assets.DeleteRow(admin.ID, pid, "structured", id1, ""); err != nil {
		t.Fatal(err)
	}
	rows2, _ := svc.Assets.ListRows(pid, "structured")
	if len(rows2) != 0 {
		t.Errorf("after delete: %+v", rows2)
	}
}

func TestExportInterviewWorksheet(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "底稿导出项目")

	results := []models.InterviewResult{
		{ItemCode: "2-1-1-001", Result: "符合", Notes: "样例备注"},
	}
	if err := svc.Interviews.SaveResults(admin.ID, pid, results, ""); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "worksheet.csv")
	n, err := svc.Interviews.ExportWorksheet(admin.ID, pid, out, "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("worksheet rows = %d, want 1", n)
	}
	raw := readFileString(t, out)
	if !strings.Contains(raw, "2-1-1-001") || !strings.Contains(raw, "符合") {
		t.Errorf("worksheet content missing: %s", raw)
	}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
