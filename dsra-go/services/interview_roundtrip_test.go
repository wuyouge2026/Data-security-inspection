package services

// interview_roundtrip_test.go —— 访谈判定统一导出/导入（用户需求项）E2E：
// ExportAllWorksheet 全量题库 → 离线模拟修改 → ImportWorksheet → 判定随导入生效 +
// 非法判定跳过 + 未匹配题号跳过 + 审计。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dsra-go/repositories"
)

func TestInterviewWorksheetRoundtrip(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "判定填写表往返验证项目")

	// 1) 全量导出（169 项，未判定判定列为空）
	out := filepath.Join(t.TempDir(), "fill.csv")
	n, err := svc.Interviews.ExportAllWorksheet(admin.ID, pid, out, "")
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if n < 160 {
		t.Fatalf("exported rows = %d (want >=160)", n)
	}
	raw, _ := os.ReadFile(out)
	if !strings.Contains(string(raw), "判定结果") || !strings.Contains(string(raw), "备注") {
		t.Fatal("表头缺失")
	}

	// 2) 模拟离线填写：改前 3 行判定 + 1 行非法判定 + 1 行未知题号
	items, _ := svc.Interviews.ListItemsAll()
	if len(items) < 3 {
		t.Fatalf("items = %d", len(items))
	}
	lines := strings.Split(strings.TrimPrefix(string(raw), "\ufeff"), "\n")
	outLines := []string{lines[0]}
	filled := 0
	for _, ln := range lines[1:] {
		ln = strings.TrimRight(ln, "\r")
		if ln == "" {
			continue
		}
		parts := strings.Split(ln, ",")
		if len(parts) < 5 {
			continue
		}
		switch {
		case filled < 3:
			parts[3] = []string{"符合", "部分符合", "不符合"}[filled]
			parts[4] = "离线填写备注"
			filled++
		case filled == 3:
			parts[3] = "非法判定" // 校验应跳过
			filled++
		case filled == 4:
			parts[0] = "NOT-EXIST-999" // 题号不在题库
			parts[3] = "符合"
			filled++
		}
		outLines = append(outLines, strings.Join(parts, ","))
	}
	fillPath := filepath.Join(t.TempDir(), "filled.csv")
	if err := os.WriteFile(fillPath, []byte("\ufeff"+strings.Join(outLines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}

	fillRaw, _ := os.ReadFile(fillPath)
	t.Logf("filled.csv 前 5 行:\n%s", strings.Join(strings.Split(strings.TrimPrefix(string(fillRaw), "\ufeff"), "\n")[:5], "\n"))
	// 3) 导入：3 条生效 / 2 条跳过（非法 + 未知题号）
	imported, skipped, warnings, err := svc.Interviews.ImportWorksheet(admin.ID, pid, fillPath, "")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if imported != 3 || skipped != 2 || len(warnings) != 2 {
		t.Fatalf("imported=%d skipped=%d warnings=%d (want 3/2/2)", imported, skipped, len(warnings))
	}

	// 4) 判定随导入生效（读回断言）
	updated, err := svc.Interviews.ListResultsForProject(pid)
	if err != nil {
		t.Fatal(err)
	}
	// ListResults 不含 item_code（表按 item_id 关联）——经 ItemID 反查
	idToCode := map[int64]string{}
	for _, it := range items {
		idToCode[it.ID] = it.ItemCode
	}
	got := map[string]string{}
	for _, r := range updated {
		if code, ok := idToCode[r.ItemID]; ok {
			got[code] = r.Result
		}
	}
	for i, want := range []string{"符合", "部分符合", "不符合"} {
		if got[items[i].ItemCode] != want {
			t.Fatalf("题号 %s 判定 = %q (want %q)", items[i].ItemCode, got[items[i].ItemCode], want)
		}
	}

	// 5) 审计（导入记录）
	logsFound := false
	_ = logsFound
	logs, _, err := svc.Audits.Query(repositories.QueryLogQuery{UserID: admin.ID, Keyword: "判定填写表导入", Page: 1, PageSize: 5})
	if err != nil || len(logs) == 0 {
		t.Fatalf("audit logs = %d, err=%v", len(logs), err)
	}
	logsFound = len(logs) > 0
	_ = logsFound
}
