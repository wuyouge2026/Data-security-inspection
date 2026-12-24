package services

// bank_import_test.go —— 回归：题库包导入（AC-017）必须立即生效。
// 修复前 ImportQuestionBank 仅把包落盘到 data/questionbanks/，无任何消费方，
// 前端提示"导入成功"但内置题库纹丝不动。修复后按 item_code UPSERT：
// 同码替换内容、新码追加，且新码可直接保存访谈结果（外键闭环）。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"dsra-go/models"
)

func TestImportQuestionBankTakesEffect(t *testing.T) {
	svc := newBundleTestServices(t)
	if err := svc.Bootstrap(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "题库导入回归项目")

	base, err := svc.Interviews.LoadItems("")
	if err != nil || len(base) == 0 {
		t.Fatalf("builtin items: %v (n=%d)", err, len(base))
	}
	baseCode := base[0].ItemCode
	baseCount := len(base)

	// 构造题库包：同码替换第 1 项内容 + 追加一个新码
	pack := map[string]any{
		"std_id":  "gbt45577_2025",
		"name":    "回归题库包",
		"version": "vtest-1",
		"items": []map[string]any{
			{
				"ID": baseCode, "评估大项": "替换大项", "评估分项": "替换分项",
				"评估内容": "替换后的评估内容", "评估对象": "企业",
				"评价指标风险说明": "替换后的风险说明", "解决建议": "替换后的解决建议",
			},
			{
				"ID": "ZZ-TEST-001", "评估大项": "新增大项", "评估分项": "新增分项",
				"评估内容": "新增评估内容", "评估对象": "企业",
				"评价指标风险说明": "新增风险说明", "解决建议": "新增解决建议",
			},
		},
	}
	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(t.TempDir(), "bank.json")
	if err := os.WriteFile(packPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	meta, errs, err := svc.Interviews.ImportQuestionBank(admin.ID, packPath, "127.0.0.1")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if len(errs) > 0 {
		t.Fatalf("unexpected validation errors: %v", errs)
	}
	if meta == nil || meta.ItemCount != 2 {
		t.Errorf("meta.ItemCount = %+v, want 2", meta)
	}

	// 导入立即生效：同码内容被替换
	after, err := svc.Interviews.LoadItems("")
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != baseCount+1 {
		t.Errorf("items count = %d, want %d (base + 1 new)", len(after), baseCount+1)
	}
	var replaced, added *models.InterviewItem
	for _, it := range after {
		switch it.ItemCode {
		case baseCode:
			replaced = it
		case "ZZ-TEST-001":
			added = it
		}
	}
	if replaced == nil || replaced.Content != "替换后的评估内容" {
		t.Errorf("same-code item content not replaced: %+v", replaced)
	}
	if added == nil || added.Content != "新增评估内容" {
		t.Errorf("new-code item missing: %+v", added)
	}

	// 外键闭环：新增码可直接保存访谈结果
	if err := svc.Interviews.SaveResults(admin.ID, pid, []models.InterviewResult{
		{ItemID: added.ID, TargetType: "企业", Result: "符合"},
	}, "127.0.0.1"); err != nil {
		t.Fatalf("save result for imported new item: %v", err)
	}
	results, err := svc.Interviews.GetResults(pid)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Errorf("results = %d, want 1", len(results))
	}
}
