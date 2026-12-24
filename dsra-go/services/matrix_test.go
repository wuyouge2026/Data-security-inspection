package services

// matrix_test.go —— 通信矩阵聚合与快照对比导出测试。

import (
	"database/sql"
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dsra-go/repositories"
)

func TestMatrixAndSnapshotDiff(t *testing.T) {
	t.Setenv("DSRA_RULES_DIR", "../../rules")
	dir := t.TempDir()
	svc := mustOpenServices(t, filepath.Join(dir, "matrix.db"))
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "矩阵对比项目")

	// 直接经仓储层造两次证据导入：导入 A（2 条 finding）→ 导入 B（1 复核变更 + 1 新增）
	evidenceRepo := repositories.NewEvidenceImportRepo(svc.DB)
	importA, err := evidenceRepo.CreateImport(pid, "基线A", "1.0", "DSRA-Go", "2.0.0-dev",
		"2026-12-04T10:00:00Z", "[]", "", admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	importB, err := evidenceRepo.CreateImport(pid, "基线B", "1.0", "DSRA-Go", "2.0.0-dev",
		"2026-12-04T11:00:00Z", "[]", "", admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	_ = sql.ErrNoRows
	insertFinding := func(importID int64, rule, targetJSON, summary, review string) {
		row := &repositories.FindingRow{
			ImportID: importID, ProjectID: pid, RuleID: rule, Category: "test",
			SummaryText: summary, TargetJSON: targetJSON, ReviewStatus: review,
		}
		if _, err := evidenceRepo.InsertFinding(row); err != nil {
			t.Fatal(err)
		}
	}
	insertFinding(importA, "ASSET-HOST", `{"host":"10.0.0.1","port":"3306","service":"mysql","version":"8.0.33"}`, "发现主机 10.0.0.1", "")
	insertFinding(importA, "LB-REDIS-UNAUTH", `{"host":"10.0.0.1","port":"6379"}`, "Redis 未授权", "")
	insertFinding(importB, "ASSET-HOST", `{"host":"10.0.0.1","port":"3306","service":"mysql","version":"8.0.33"}`, "发现主机 10.0.0.1", "")
	insertFinding(importB, "LB-REDIS-UNAUTH", `{"host":"10.0.0.1","port":"6379"}`, "Redis 未授权", "confirmed") // 复核状态变更
	insertFinding(importB, "OB-HIGH-RISK-REGION", `{"dst_ip":"8.8.8.8","region":"US"}`, "出境连接", "")            // 新增

	// ---- 通信矩阵 ----
	matrixPath := filepath.Join(dir, "comm_matrix.csv")
	total, err := svc.Matrix.ExportCommMatrix(admin.ID, pid, matrixPath, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if total < 2 {
		t.Errorf("matrix rows = %d, want >=2", total)
	}
	rows := readCSV(t, matrixPath)
	flat := flattenRows(rows)
	joined := strings.Join(flat, "\n")
	if !strings.Contains(joined, "10.0.0.1") || !strings.Contains(joined, "mysql") {
		t.Errorf("matrix missing host/service rows:\n%s", joined)
	}
	for _, line := range rows {
		joinedLine := strings.Join(line, "|")
		if strings.Contains(joinedLine, "10.0.0.1|3306") && strings.Contains(joinedLine, "8.0.33") {
			return // mysql 行版本列校验通过
		}
	}
	t.Errorf("mysql matrix row with version missing:\n%s", joined)

	// ---- 快照对比 ----
	diffPath := filepath.Join(dir, "diff.csv")
	summary, err := svc.Matrix.ExportSnapshotDiff(admin.ID, pid, importA, importB, diffPath, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, "新增 1") || !strings.Contains(summary, "变更 1") {
		t.Errorf("diff summary = %q", summary)
	}
	drows := readCSV(t, diffPath)
	joined = strings.Join(flattenRows(drows), "\n")
	if !strings.Contains(joined, "OB-HIGH-RISK-REGION") {
		t.Errorf("added row missing: %s", joined)
	}
	if !strings.Contains(joined, "确认") || !strings.Contains(joined, "confirmed") {
		t.Errorf("changed row (review status) missing: %s", joined)
	}
}

func flattenRows(rows [][]string) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, strings.Join(r, "|"))
	}
	return out
}

func readCSV(t *testing.T, path string) [][]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rd := csv.NewReader(f)
	rd.FieldsPerRecord = -1 // 分段导出允许空段行
	records, err := rd.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return records
}
