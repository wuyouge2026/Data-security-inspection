package services

// risk_smart_test.go —— NLP 智能评定（规则层 + 降级链路）验证：
// ① adviseRule 词表判定差异化 ② AnalyzeBatchSmart 全链路（SKIP_REAL 环境 → 纯规则）
// ③ 入库/审计。真模型链路由带 DSRA_NLP_MODEL 的环境另行验证（RoBERTa sidecar）。

import (
	"strings"
	"testing"

	"dsra-go/models"
	"dsra-go/repositories"
)

func TestAdviseRule(t *testing.T) {
	cases := []struct {
		desc     string
		wantHaz  int
		wantLik  int
	}{
		{"存在特权账户、关键数据处理岗位未设立双人双岗风险", 4, 3},   // 特权账户→4；未设立→3
		{"存在未针对数据安全岗位人员进行专项培训和考核风险", 2, 3},  // 培训→2；未针对→3
		{"存在数据安全制度缺失或不完善风险", 3, 3},                       // 制度→3；缺失→3
		{"存在未建立数据分类分级制度风险", 3, 3},                          // 分类分级→3；未建立→3
		{"存在数据安全制度变情后未能有效监督检查风险", 3, 2},           // 监督→3；未有效→2
	{"存在敏感数据岗位和人员未梳理风险", 3, 3},                       // 默认3；未梳理→3
	{"存在转岗、离职人员账号及权限未及时回收处理风险", 4, 3},           // 转岗离职→4；未及时→3
	{"弱口令和未定期更换密码，鉴别机制单一，影响层面：对企业而言，权限泛滥导致数据资产裸奔。", 4, 2}, // 新版分层：弱口令→4；未定期→2
	}
	for _, c := range cases {
		adv := adviseRule(c.desc, "测试类别")
		if adv.Hazard != c.wantHaz || adv.Likelihood != c.wantLik {
			t.Errorf("adviseRule(%q) = h%d/l%d (want h%d/l%d) reason=%s",
				c.desc, adv.Hazard, adv.Likelihood, c.wantHaz, c.wantLik, adv.Reason)
		}
		if adv.Method != "rules" {
			t.Errorf("method = %s", adv.Method)
		}
	}
}

// TestAdviseRuleScoresStatementOnly 新版分层描述：评分只看缺陷陈述，影响文案中的
// “大规模数据泄露/核心数据/泄露”等高分词不得抬升定级（h4-h5）。
func TestAdviseRuleScoresStatementOnly(t *testing.T) {
	longDesc := "数据安全管理制度缺失或不完善，数据处理活动缺乏统一的制度约束、职责划分和操作依据，" +
		"各层面存在如下风险：对个人而言，个人信息与隐私等合法权益易受到侵害；对企业而言，数据泄露、篡改、滥用等安全事件易发多发；" +
		"对社会而言，易诱发大规模数据泄露与黑灰产交易；对国家而言，重要数据和核心数据缺乏制度性保护，可能危害国家安全与社会公共利益。"
	cases := []struct {
		desc    string
		wantHaz int
		wantLik int
	}{
		{longDesc, 3, 3},    // 陈述段：制度→3；缺失→3；影响段中的核心数据(5)/泄露(4)不计入
		{"弱口令和未定期更换密码，鉴别机制单一，影响层面：对企业而言，弱口令与越权访问成为攻击突破口，核心数据泄露风险。", 4, 2}, // 新版标记：影响层“核心数据(5)/泄露(4)”不计入；陈述段弱口令→4、未定期→2
		{"数据安全管理制度缺失或不完善，制度约束全面缺位，影响层面：对企业而言，数据泄露、篡改、滥用等安全事件易发多发。", 3, 3}, // 新版标记：制度→3；缺失→3；影响段泄露不计入
		{"人员保密约束缺失导致数据泄露，保密约束、培训考核与离岗管理失控，各层面存在如下风险：对个人而言，个人信息被内部人员窥探；对企业而言，内部泄密成主要风险源；对社会而言，信任受损；对国家而言，重要数据可能外泄。", 4, 3}, // 陈述段本身含泄露→4（合理，非影响段污染）
		{"个人信息处理规则不清晰准确，告知不真实不完整，各层面存在如下风险：对个人而言，个人在不知情下失去控制；对企业而言，程序违规面临处罚；对社会而言，信息不对称加剧；对国家而言，法律实施透明度受损。", 3, 2}, // 默认3；不完善→2
		{"各层面存在如下风险：对企业而言，数据泄露与核心数据外泄。", 3, 2}, // AUD-P3-01：以标记开头→空陈述段→落入默认危害3/可能性2，影响文案不得抬级
	}
	for _, c := range cases {
		adv := adviseRule(c.desc, "测试类别")
		if adv.Hazard != c.wantHaz || adv.Likelihood != c.wantLik {
			t.Errorf("adviseRule long-desc = h%d/l%d (want h%d/l%d) reason=%s",
				adv.Hazard, adv.Likelihood, c.wantHaz, c.wantLik, adv.Reason)
		}
	}
}

func TestAnalyzeBatchSmartFlow(t *testing.T) {
	t.Setenv("DSRA_NLP_SKIP_REAL", "1") // 强制规则模式（sidecar 不启动）
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "智能评定验证项目")

	descs := []string{
		"存在特权账户、关键数据处理岗位未设立双人双岗风险",   // h4
		"存在未针对数据安全岗位人员进行专项培训和考核风险", // h2
		"存在数据安全制度缺失或不完善风险",                   // h3
	}
	var ids []int64
	for i, d := range descs {
		id, err := svc.Risks.Identify(admin.ID, &models.Risk{
			ProjectID: pid, RiskDimension: "数据安全管理",
			RiskCategory: "智能评定测试", RiskDescription: d,
		}, "")
		if err != nil {
			t.Fatalf("identify %d: %v", i, err)
		}
		ids = append(ids, id)
	}

	outs, err := svc.Risks.AnalyzeBatchSmart(admin.ID, ids, "127.0.0.1")
	if err != nil {
		t.Fatalf("smart batch: %v", err)
	}
	if len(outs) != 3 {
		t.Fatalf("outcomes = %d", len(outs))
	}
	// 判定差异化（解决同值化的核心验收点）
	hazards := map[int]bool{}
	for i, o := range outs {
		if o.Method != "rules" {
			t.Fatalf("outcome %d method = %s (SKIP_REAL 应为 rules)", i, o.Method)
		}
		if o.Reason == "" {
			t.Fatalf("outcome %d reason empty", i)
		}
		hazards[o.Hazard] = true
		// 每条与 adviseRule 期望一致
		if o.Hazard != []int{4, 2, 3}[i] {
			t.Fatalf("outcome %d hazard = %d (want %d)", i, o.Hazard, []int{4, 2, 3}[i])
		}
	}
	if len(hazards) < 3 {
		t.Fatalf("判定未差异化：hazards=%v", hazards)
	}
	// 分值一致性：score = hazard × likelihood
	for _, o := range outs {
		if o.Score != o.Hazard*o.Likelihood {
			t.Fatalf("outcome %d score=%d h=%d l=%d", o.RiskID, o.Score, o.Hazard, o.Likelihood)
		}
	}

	// 入库断言
	analyses, err := svc.Risks.ListAnalysis(pid)
	if err != nil || len(analyses) != 3 {
		t.Fatalf("analysis rows = %d, err=%v", len(analyses), err)
	}

	// 审计（智能评定汇总日志）
	logs, _, err := svc.Audits.Query(repositories.QueryLogQuery{UserID: admin.ID, Keyword: "智能评定", Page: 1, PageSize: 10})
	if err != nil || len(logs) == 0 {
		t.Fatalf("audit logs = %d, err=%v", len(logs), err)
	}
	if !strings.Contains(logs[0].OperationContent, "规则词表") {
		t.Fatalf("audit content = %s", logs[0].OperationContent)
	}
}
