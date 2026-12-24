package main

// perf.go —— 性能基准（真实二进制路径：DSRA-Go.exe -perf）。
// 环境策略禁止执行临时目录新编译 exe（go test/go run 被拦），性能测试经主 exe
// 执行（已批准），造 110 风险/169 判定/110 分析 → 核心操作耗时表。

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dsra-go/core"
	"dsra-go/models"
	"dsra-go/services"
)

func runPerf() int {
	fmt.Println("== DSRA-Go 性能基准（-perf）==")
	fmt.Printf("    版本 %s · 开始 %s\n", Version, time.Now().Format("2006-01-02 15:04:05"))
	rulesDir := findRulesDir()
	os.Setenv("DSRA_RULES_DIR", rulesDir)
	os.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123")
	os.Setenv("DSRA_NLP_SKIP_REAL", "1")
	fmt.Printf("    规则库 %s\n\n", rulesDir)

	dir, err := os.MkdirTemp("", "dsra-perf-*")
	if err != nil {
		fmt.Println("临时目录:", err)
		return 1
	}
	defer os.RemoveAll(dir)
	db, err := core.MustOpen(filepath.Join(dir, "perf.db"))
	if err != nil {
		fmt.Println("数据库:", err)
		return 1
	}
	defer db.Close()
	svc := services.New(db)
	if err := svc.Bootstrap(dir); err != nil {
		fmt.Println("bootstrap:", err)
		return 1
	}
	// 自检用固定初始口令 → 重置为非强制改密，以便执行业务操作
	admin, err := svc.Auth.Login("admin", "admin123", "127.0.0.1")
	if err != nil {
		fmt.Println("login:", err)
		return 1
	}
	_ = svc.Auth.ChangePassword(admin.ID, "admin123", "Perf#2026!aa", "127.0.0.1")
	admin, _ = svc.Auth.Login("admin", "Perf#2026!aa", "127.0.0.1")

	pid, err := svc.Projects.Create(admin.ID, "性能测试项目", "perf", "127.0.0.1")
	if err != nil {
		fmt.Println("project:", err)
		return 1
	}

	// ---- 造数 ----
	dims := []string{"数据安全管理", "数据处理活动", "数据安全技术", "个人信息保护"}
	t0 := time.Now()
	var riskIDs []int64
	for i := 0; i < 110; i++ {
		id, ierr := svc.Risks.Identify(admin.ID, &models.Risk{
			ProjectID: pid, RiskDimension: dims[i%4], RiskCategory: "性能测试类别",
			RiskDescription: fmt.Sprintf("存在性能测试风险条目 #%d（特权账户/日志/备份场景）", i),
		}, "")
		if ierr == nil {
			riskIDs = append(riskIDs, id)
		}
	}
	items, _ := svc.Interviews.ListItemsAll()
	var results []models.InterviewResult
	for i, it := range items {
		if i >= 169 {
			break
		}
		results = append(results, models.InterviewResult{ItemID: it.ID, ItemCode: it.ItemCode,
			Result: []string{"符合", "部分符合", "不符合"}[i%3], Notes: "性能测试"})
	}
	_ = svc.Interviews.SaveResults(admin.ID, pid, results, "")
	_, _ = svc.Risks.AnalyzeBatch(admin.ID, riskIDs, 3, 2, "")
	fmt.Printf("造数（风险 %d / 判定 %d / 分析 110）：%.0f ms\n\n", len(riskIDs), len(results), time.Since(t0).Seconds()*1000)

	bench := func(name string, n int, fn func() error) {
		_ = fn()
		start := time.Now()
		fails := 0
		for i := 0; i < n; i++ {
			if err := fn(); err != nil {
				fails++
			}
		}
		avg := time.Since(start).Seconds() * 1000 / float64(n)
		mark := ""
		if fails > 0 {
			mark = fmt.Sprintf("  ⚠ 失败 %d", fails)
		}
		fmt.Printf("  %-44s %8.2f ms/次（%d 次）%s\n", name, avg, n, mark)
	}

	fmt.Println("== 读操作（110 风险 / 169 题库 / 110 分析）==")
	bench("ListRisks（全量 110 条）", 20, func() error { _, e := svc.Risks.List(pid, ""); return e })
	bench("ListAnalysis（110 条）", 20, func() error { _, e := svc.Risks.ListAnalysis(pid); return e })
	bench("ListItemsAll（题库 169+层面计算）", 20, func() error { _, e := svc.Interviews.ListItemsAll(); return e })
	bench("ListResultsForProject（169 判定）", 20, func() error { _, e := svc.Interviews.ListResultsForProject(pid); return e })
	bench("ListClassificationDrafts", 20, func() error { _, e := svc.Classify.ListClassificationDrafts(pid); return e })
	bench("ListTechCheckResults", 20, func() error { _, e := svc.TechChecks.List(pid); return e })

	fmt.Println("== 写操作 ==")
	bench("单条 Identify（含审计）", 10, func() error {
		_, e := svc.Risks.Identify(admin.ID, &models.Risk{ProjectID: pid, RiskDimension: "数据安全技术",
			RiskCategory: "perf", RiskDescription: "性能单写"}, "")
		return e
	})
	bench("批量 AnalyzeBatch（110 条重评）", 5, func() error { _, e := svc.Risks.AnalyzeBatch(admin.ID, riskIDs, 3, 2, ""); return e })
	bench("三源生成（幂等跳过）", 5, func() error { _, e := svc.Risks.GenerateFromAllSources(admin.ID, pid, ""); return e })

	fmt.Println("== 导出/导入 ==")
	ws := filepath.Join(dir, "ws.csv")
	bench("导出判定表 CSV（169 行）", 5, func() error { _, e := svc.Interviews.ExportAllWorksheet(admin.ID, pid, ws, ""); return e })
	outline := filepath.Join(dir, "outline.xlsx")
	bench("导出企业提纲 xlsx（89 行+下拉）", 3, func() error { _, e := svc.Interviews.ExportEnterpriseOutlineXlsx(admin.ID, pid, outline, ""); return e })
	bench("导入判定表 CSV（169 行）", 5, func() error { _, _, _, e := svc.Interviews.ImportWorksheet(admin.ID, pid, ws, ""); return e })

	fmt.Println("== 报告（110 风险 + 10 章）==")
	repDir := filepath.Join(dir, "reports")
	bench("生成 DOCX 报告", 3, func() error { _, e := svc.Reports.GenerateDocx(admin.ID, pid, repDir, ""); return e })
	bench("生成 PDF 报告", 2, func() error { _, e := svc.Reports.GeneratePDF(admin.ID, pid, repDir, ""); return e })
	bench("生成 Excel 底稿", 3, func() error { _, e := svc.Reports.GenerateExcel(admin.ID, pid, repDir, ""); return e })

	fmt.Println("== 审计链 ==")
	bench("审计哈希链全链校验", 5, func() error { _, e := svc.Audits.VerifyChain(); return e })

	fmt.Println("== 并发读（10 并发 × ListRisks）==")
	start := time.Now()
	done := make(chan struct{}, 10)
	for i := 0; i < 10; i++ {
		go func() { _, _ = svc.Risks.List(pid, ""); done <- struct{}{} }()
	}
	for i := 0; i < 10; i++ {
		<-done
	}
	fmt.Printf("  10 并发全量列表读取总耗时 %.1f ms\n\nPERF_DONE\n", time.Since(start).Seconds()*1000)
	return 0
}
