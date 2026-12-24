package repositories

import (
	"fmt"
	"testing"
	"time"

	"dsra-go/core"
	"dsra-go/models"
)

// BenchmarkBatchSave1k / 10k —— 批量写入基准（开发方案 G3：modernc.org/sqlite 性能验证）。
// 目标口径（S3 验证项）：1 万条访谈结果批量 UPSERT，写入耗时不应明显劣于
// Python 版（历史上同库批量保存为秒级）；同时验证 WAL + 单连接 + 事务批量
// 的组合在 Go 侧可用。运行：go test ./repositories -bench BatchSave -benchtime 1x
func BenchmarkBatchSave1k(b *testing.B) {
	benchmarkBatchSave(b, 1000)
}

func BenchmarkBatchSave10k(b *testing.B) {
	benchmarkBatchSave(b, 10000)
}

func benchmarkBatchSave(b *testing.B, n int) {
	b.Helper()
	b.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 固定初始口令（审计修复 #4 后默认随机）
	dir := b.TempDir()
	db, err := core.MustOpen(dir + "bench.db")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	users := NewUserRepo(db)
	if err := users.EnsureDefaultAdmin(); err != nil {
		b.Fatal(err)
	}
	admin, _ := users.GetByUsername("admin")
	projects := NewProjectRepo(db)
	projectID, err := projects.Create("基准项目", "基准单位", admin.ID)
	if err != nil {
		b.Fatal(err)
	}
	repo := NewInterviewRepo(db)
	if _, err := repo.ImportItemsJSON("../testdata/golden/interview_items.json"); err != nil {
		b.Fatal(err)
	}
	items, err := repo.ListItems("")
	if err != nil {
		b.Fatal(err)
	}
	if len(items) == 0 {
		b.Fatal("no items imported")
	}

	// 构造 n 条结果（循环复用题库题项）
	results := make([]models.InterviewResult, 0, n)
	verdicts := []string{"符合", "部分符合", "不符合", "不适用"}
	for i := 0; i < n; i++ {
		results = append(results, models.InterviewResult{
			ItemID:     items[i%len(items)].ID,
			TargetType: "企业",
			Result:     verdicts[i%len(verdicts)],
			Notes:      fmt.Sprintf("基准记录 %d @ %s", i, time.Now().UTC().Format(time.RFC3339)),
			CreatedBy:  admin.ID,
			UpdatedBy:  admin.ID,
		})
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := repo.SaveResultsBatch(projectID, results); err != nil {
			b.Fatalf("batch save %d rows: %v", n, err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(n)/b.Elapsed().Seconds(), "rows/s")
}
