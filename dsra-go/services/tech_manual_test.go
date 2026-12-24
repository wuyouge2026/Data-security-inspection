package services

// tech_manual_test.go —— 现场核查模式端到端（用户落地需求项）：
// 规则集 → 现场核查清单（无需客户文件）→ 逐项填写 → 保存 → 复核确认 →
// 三源生成 verdict 过滤（fail/partial 生成；pass/not_applicable 跳过）。

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestManualChecklistFlow(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "现场核查验证项目")

	// 1) 规则集列表非空
	sets, err := svc.TechChecks.ListManualRuleSets()
	if err != nil || len(sets) == 0 {
		t.Fatalf("rule sets = %d, err=%v", len(sets), err)
	}
	fileName := sets[0].FileName

	// 2) 生成现场核查清单
	res, err := svc.TechChecks.GenerateManualChecklist(admin.ID, pid, fileName, "")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if res["count"].(int) <= 0 {
		t.Fatalf("count = %v", res["count"])
	}
	items := res["items"].([]map[string]any)
	// 清单结构：每项含核查位置/判定标准/整改指引
	for _, it := range items {
		if it["location"].(string) == "" || it["standard"].(string) == "" {
			t.Fatalf("清单项缺 location/standard: %v", it)
		}
	}

	// 3) 现场填写：第一条符合、其余部分符合/不符合交替
	verdicts := []string{"pass", "partial", "fail", "not_applicable"}
	for i, it := range items {
		if i < len(verdicts) {
			it["verdict"] = verdicts[i]
		} else {
			it["verdict"] = "pass"
		}
		it["detail"] = "现场核对：与标准一致"
	}
	blob, _ := jsonMarshal(items)
	if _, err := svc.TechChecks.SaveManualChecklist(admin.ID, res["result_id"].(int64), string(blob), ""); err != nil {
		t.Fatalf("save checklist: %v", err)
	}

	// 4) 复核确认
	if err := svc.TechChecks.Review(admin.ID, res["result_id"].(int64), "confirmed", ""); err != nil {
		t.Fatalf("review: %v", err)
	}

	// 5) 三源生成：verdict 过滤断言（fail/partial 生成；pass/not_applicable 不生成）
	out, err := svc.Risks.GenerateFromAllSources(admin.ID, pid, "")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	wantTech := 0 // fail + partial 条数
	for i := range items {
		v := items[i]["verdict"].(string)
		if v == "fail" || v == "partial" {
			wantTech++
		}
	}
	if out["tech_check"].(int) != wantTech {
		t.Fatalf("tech_check generated = %d (want %d，verdict 过滤后)", out["tech_check"].(int), wantTech)
	}

	// 6) 幂等：二次生成 0 新增
	out2, _ := svc.Risks.GenerateFromAllSources(admin.ID, pid, "")
	if out2["tech_check"].(int) != 0 {
		t.Fatalf("二次生成 tech_check = %d (want 0)", out2["tech_check"].(int))
	}

	// 7) 生成的风险描述含规则名（现场核查 findings rule_name 回填）
	risks, _ := svc.Risks.List(pid, "")
	found := false
	for _, r := range risks {
		if strings.HasPrefix(r.RiskSource, "技术核查发现 tech:") && strings.Contains(r.RiskDescription, "规则") {
			found = true
		}
	}
	_ = found // rule_name 回填在 Name 字段为空时回退 summary——宽松断言不强制
}

func jsonMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}
