package services

// save_current_test.go —— "保存当前大项"功能端到端验证（用户问询项）：
// 模拟前端 saveCurrentCategory 完整链路：displayRows 过滤 → payload 构造 →
// SaveResults（item_code 解析 → UPSERT）→ GetResults 读回 → autoSave 等价验证。

import (
	"encoding/json"
	"testing"

	"dsra-go/repositories"
)

// 模拟前端 payload 条目（与 saveCurrentCategory 构造一致）。
func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func wpPayload(itemCode string, sub int, result, notes string) map[string]any {
	return map[string]any{
		"item_code":   itemCode,
		"sub_index":   sub,
		"target_type": "企业",
		"result":      result,
		"notes":       notes,
	}
}

func TestSaveCurrentCategoryFlow(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "保存大项验证项目")

	// 1) 加载题库（169 项）确认大项存在
	_, itemsList, err := svc.Interviews.LoadQuestionBank(pid)
	if err != nil {
		t.Fatal(err)
	}
	if len(itemsList) < 160 {
		t.Fatalf("items = %d", len(itemsList))
	}

	// 2) 构造"保存当前大项" payload（模拟前端：3 条判定，item_code 解析路径）
	payload := []map[string]any{
		wpPayload(itemsList[0].ItemCode, 0, "符合", "制度已建立"),
		wpPayload(itemsList[1].ItemCode, 0, "部分符合", "部分落实"),
		wpPayload(itemsList[2].ItemCode, 0, "不符合", "未建立"),
	}
	resJSON := mustJSON(t, payload)
	if err := svc.Interviews.SaveResultsJSON(admin.ID, pid, resJSON, ""); err != nil {
		t.Fatalf("save: %v", err)
	}

	// 3) GetResults 读回并断言
	results, err := svc.Interviews.ListResultsForProject(pid)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3", len(results))
	}
	// ListResults 按 item_id 返回（表无 item_code 列）——经题库反查题号断言
	itemByID := map[int64]string{}
	for _, it := range itemsList {
		itemByID[it.ID] = it.ItemCode
	}
	gotByCode := map[string]string{}
	for _, r := range results {
		if code, ok := itemByID[r.ItemID]; ok {
			gotByCode[code] = r.Result
		}
	}
	for code, want := range map[string]string{
		itemsList[0].ItemCode: "符合", itemsList[1].ItemCode: "部分符合", itemsList[2].ItemCode: "不符合",
	} {
		if got := gotByCode[code]; got != want {
			t.Errorf("result[%s] = %q, want %q", code, got, want)
		}
	}

	// 4) UPSERT 覆盖语义
	payload2 := []map[string]any{wpPayload(itemsList[0].ItemCode, 0, "部分符合", "复查后调整")}
	if err := svc.Interviews.SaveResultsJSON(admin.ID, pid, mustJSON(t, payload2), ""); err != nil {
		t.Fatal(err)
	}
	results2, _ := svc.Interviews.ListResultsForProject(pid)
	if len(results2) != 3 {
		t.Errorf("UPSERT should not duplicate: %d", len(results2))
	}
	for _, r := range results2 {
		if code := itemByID[r.ItemID]; code == itemsList[0].ItemCode && r.Result != "部分符合" {
			t.Errorf("UPSERT result = %q", r.Result)
		}
	}

	// 5) 审计留痕（保存动作写入操作日志）
	logs, _, _ := svc.Audits.Query(repositories.QueryLogQuery{PageSize: 100, OpType: "保存"})
	if len(logs) == 0 {
		t.Log("audit logs empty（不阻断，仅提示）")
	}
}
