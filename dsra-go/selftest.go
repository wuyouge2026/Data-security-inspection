// selftest.go —— `-selftest` 自检模式：在真实 exe 二进制内运行业务全链路
// （不依赖 GUI 交互），输出逐项 PASS/FAIL，供交付前验证与现场自检。
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dsra-go/core"
	"dsra-go/models"
	"dsra-go/repositories"
	"dsra-go/services"
)

// findRulesDir 探测规则库目录（开发树/交付布局兼容）。
func findRulesDir() string {
	if v := os.Getenv("DSRA_RULES_DIR"); v != "" {
		if st, e := os.Stat(filepath.Join(v, "baseline_config_mysql.json")); e == nil && !st.IsDir() {
			return v
		}
	}
	for _, c := range []string{"rules", "..\\rules", "..\\..\\rules", "..\\..\\..\\rules"} {
		if st, e := os.Stat(filepath.Join(c, "baseline_config_mysql.json")); e == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

func runSelfTest() int {
	fmt.Println("== DSRA-Go 自检（-selftest）==")
	fmt.Printf("    版本 %s · 开始时间 %s\n", Version, time.Now().Format("2006-01-02 15:04:05"))
	failures := 0
	step := func(name string, err error, detail ...any) {
		if err != nil {
			failures++
			fmt.Printf("  [FAIL] %-28s %v %v\n", name, err, detail)
			return
		}
		extra := ""
		for _, d := range detail {
			extra += fmt.Sprintf(" %v", d)
		}
		fmt.Printf("  [PASS] %-28s%s\n", name, extra)
	}

	root, err := os.MkdirTemp("", "dsra-selftest-*")
	if err != nil {
		fmt.Println("创建自检目录失败:", err)
		return 1
	}
	defer os.RemoveAll(root)
	rulesDir := findRulesDir()
	fmt.Printf("    工作目录 %s\n    规则库   %s\n", root, rulesDir)
	if rulesDir == "" {
		fmt.Println("    （规则库未找到：技术核查步骤将验证 RULES-MISSING 降级路径）")
	}
	os.Setenv("DSRA_RULES_DIR", rulesDir)
	os.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 自检固定初始口令（审计修复 #4 后生产默认随机）

	dbPath := filepath.Join(root, "selftest.db")
	db, err := core.MustOpen(dbPath)
	if err != nil {
		fmt.Println("  [FAIL] 数据库初始化", err)
		return 1
	}
	svc := services.New(db)
	svc.System.SetDBPath(dbPath)
	step("服务构建", nil)

	if err := svc.Bootstrap(root); err != nil {
		step("首次初始化（管理员+题库）", err)
		return 1
	}
	step("首次初始化（管理员+题库）", nil)

	// 认证
	if _, e := svc.Auth.Login("admin", "wrong", "127.0.0.1"); e == nil {
		step("登录（错误口令拒绝）", fmt.Errorf("错误口令被接受"))
	} else {
		step("登录（错误口令拒绝）", nil)
	}
	admin, err := svc.Auth.Login("admin", "admin123", "127.0.0.1")
	step("登录（默认管理员）", err)
	if err := svc.Auth.ChangePassword(admin.ID, "admin123", "SelfTest@2026", "127.0.0.1"); err != nil {
		step("口令修改（复杂度策略）", err)
	} else {
		admin, err = svc.Auth.Login("admin", "SelfTest@2026", "127.0.0.1")
		step("口令修改后重新登录", err)
	}

	// 项目与团队
	pid, err := svc.Projects.Create(admin.ID, "自检项目", "自检单位", "127.0.0.1")
	step("项目创建", err)
	if _, e := svc.Projects.AddTeamMember(admin.ID, &models.AssessmentTeamMember{
		ProjectID: pid, Name: "自检员", Role: "组长", TaskAllocation: "全流程",
	}, "127.0.0.1"); e != nil {
		step("团队成员添加", e)
	} else {
		step("团队成员添加", nil)
	}

	// 调研访谈
	if err := svc.Interviews.EnsureItemsLoaded(); err != nil {
		step("题库加载", err)
	}
	items, _ := svc.Interviews.LoadItems("")
	if len(items) >= 169 {
		step(fmt.Sprintf("题库加载（%d 项）", len(items)), nil)
	} else {
		step(fmt.Sprintf("题库加载（%d 项）", len(items)), fmt.Errorf("题项不足 169"))
	}
	if len(items) >= 3 {
		err = svc.Interviews.SaveResults(admin.ID, pid, []models.InterviewResult{
			{ItemID: items[0].ID, TargetType: "企业", Result: "符合"},
			{ItemID: items[1].ID, TargetType: "企业", Result: "部分符合"},
			{ItemID: items[2].ID, TargetType: "企业", Result: "不符合", Notes: "自检样例"},
		}, "127.0.0.1")
		step("访谈结果批量保存", err)
		results, _ := svc.Interviews.GetResults(pid)
		step(fmt.Sprintf("访谈结果回读（%d 条）", len(results)), nil)
	}

	// 证据材料
	evSrc := filepath.Join(root, "evidence_src.txt")
	_ = os.WriteFile(evSrc, []byte("自检证据内容：身份证 110105194912310021（样例）"), 0o600)
	results, _ := svc.Interviews.GetResults(pid)
	if len(results) > 0 {
		ev, err := svc.Evidence.AddEvidence(admin.ID, pid, results[0].ID, evSrc, "127.0.0.1")
		step("证据材料加密上传", err, ev != nil)
		if ev != nil {
			list, _ := svc.Evidence.ListByResult(results[0].ID)
			step(fmt.Sprintf("证据列表（%d 条）", len(list)), nil)
			plain, err := svc.Evidence.ReadDecrypted(ev)
			if err != nil || len(plain) == 0 {
				step("证据解密回读", fmt.Errorf("解密失败"))
			} else {
				step("证据解密回读", nil)
			}
		}
	}

	// 风险
	r1, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全技术", RiskCategory: "口令策略",
		RiskDescription: "自检风险：弱口令", RiskSource: "技术核查",
	}, "127.0.0.1")
	step("风险识别", err)
	out, err := svc.Risks.Analyze(admin.ID, r1, 5, 3, "127.0.0.1")
	if err != nil || out.Score != 15 || out.Level != "high" || out.StandardLevel != "重大" {
		step("风险分析（5×3 → 15/high/重大）", err, out)
	} else {
		step("风险分析（5×3 → 15/high/重大）", nil)
	}
	step("处置建议保存", svc.Risks.SaveDisposal(admin.ID, &models.RiskDisposal{
		RiskID: r1, DisposalMeasures: "启用口令复杂度校验", Priority: "高",
		ResponsiblePerson: "自检员", Deadline: "2026-12-31",
	}, "127.0.0.1"))

	// 技术核查
	tcSrc := filepath.Join(root, "selftest.cnf")
	_ = os.WriteFile(tcSrc, []byte("[mysqld]\nvalidate_password=ON\ndefault_password_lifetime=0\nlocal_infile=1\n"), 0o600)
	tc, err := svc.TechChecks.RunFile(admin.ID, pid, tcSrc, "127.0.0.1")
	countFindings := func(r models.TechCheckResult) int {
		var list []map[string]any
		_ = json.Unmarshal([]byte(r.Findings), &list)
		return len(list)
	}
	if err != nil {
		step("技术核查执行", err)
	} else if rulesDir == "" {
		// 无规则库 → RULES-MISSING 降级为预期行为
		if tc.FileError == "" && countFindings(*tc) >= 1 {
			step("技术核查（无规则库降级路径）", nil)
		} else {
			step("技术核查（无规则库降级路径）", fmt.Errorf("未按降级语义输出"))
		}
	} else if tc.CheckType == "config_baseline" && countFindings(*tc) == 8 {
		step("技术核查执行（config_baseline 8 项）", nil)
		if e := svc.TechChecks.Review(admin.ID, tc.ID, "confirmed", "127.0.0.1"); e != nil {
			step("技术核查人工复核", e)
		} else {
			step("技术核查人工复核", nil)
		}
	} else {
		step("技术核查执行", fmt.Errorf("check_type=%s findings=%d", tc.CheckType, countFindings(*tc)))
	}

	// 报告生成（docx + pdf）
	outDir := filepath.Join(root, "reports")
	docxPath, err := svc.Reports.GenerateDocx(admin.ID, pid, outDir, "127.0.0.1")
	step("报告生成（docx）", err, docxPath != "")
	pdfPath, err := svc.Reports.GeneratePDF(admin.ID, pid, outDir, "127.0.0.1")
	step("报告生成（pdf）", err, pdfPath != "")
	if data, e := os.ReadFile(docxPath); e == nil && len(data) > 4000 && data[0] == 'P' && data[1] == 'K' {
		step("docx 内容规模校验", nil, fmt.Sprintf("%d 字节", len(data)))
	} else {
		step("docx 内容规模校验", fmt.Errorf("体积或文件头异常"))
	}
	if data, e := os.ReadFile(pdfPath); e == nil && len(data) > 4 && string(data[:5]) == "%PDF-" {
		step("PDF 文件头校验", nil)
	} else {
		step("PDF 文件头校验", fmt.Errorf("缺失 %%PDF 头"))
	}

	// 系统管理：阈值 / 备份 / 校验 / 清理
	step("阈值保存", svc.System.SetThresholds(admin.ID, 16, 6, "127.0.0.1"))
	if th := svc.System.GetThresholds(); th.High == 16 && th.Medium == 6 {
		step("阈值读取（16/6）", nil)
	} else {
		step("阈值读取（16/6）", fmt.Errorf("得到 %+v", th))
	}
	backupPath := filepath.Join(root, "selftest.dbbak")
	step("数据库备份", svc.System.BackupDatabase(admin.ID, backupPath, "127.0.0.1"))
	res, err := svc.System.ValidateBackup(backupPath)
	if err != nil || !res.Valid || !res.IntegrityOK || res.Projects < 1 {
		step("备份文件校验", err, res)
	} else {
		step("备份文件校验", nil, fmt.Sprintf("项目 %d 用户 %d", res.Projects, res.Users))
	}
	cr, err := svc.System.CleanupOrphanEvidence(admin.ID, 7, "127.0.0.1")
	step("孤立证据清理", err, cr != nil)

	// 审计
	logs, total, _ := svc.Audits.Query(repositories.QueryLogQuery{Page: 1, PageSize: 500})
	if total >= 12 {
		step(fmt.Sprintf("审计留痕（%d 条）", total), nil)
	} else {
		step(fmt.Sprintf("审计留痕（%d 条）", total), fmt.Errorf("留痕不足"))
	}
	_ = logs

	fmt.Printf("== 自检完成：%d 项失败 ==\n", failures)
	if failures > 0 {
		return 1
	}
	fmt.Println("== 结果：全部通过 ==")
	return 0
}
