package layera

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"dsra-go/engines"
)

// goldenTechCheck 与 gen_techcheck_fixtures.py 产出的 techcheck_golden.json 对应。
type goldenTechCheck struct {
	GeneratedOn string `json:"generated_on"`
	Entries     []struct {
		File   string          `json:"file"`
		Kind   string          `json:"kind"`
		Result TechCheckResult `json:"result"`
	} `json:"entries"`
}

func loadTechCheckGolden(t *testing.T) goldenTechCheck {
	t.Helper()
	data, err := os.ReadFile("../../testdata/golden/techcheck_golden.json")
	if err != nil {
		t.Fatalf("missing golden fixture (run scripts/gen_techcheck_fixtures.py): %v", err)
	}
	var g goldenTechCheck
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatalf("parse golden: %v", err)
	}
	return g
}

// assertResultParity 全字段对等断言（三层结构：元数据/题项/明细）。
func assertResultParity(t *testing.T, label string, got, want *TechCheckResult) {
	t.Helper()
	if got.CheckType != want.CheckType {
		t.Errorf("[%s] check_type = %q, want %q", label, got.CheckType, want.CheckType)
	}
	if got.FileHash != want.FileHash {
		t.Errorf("[%s] file_hash mismatch", label)
	}
	if got.FileError != want.FileError {
		t.Errorf("[%s] file_error = %q, want %q", label, got.FileError, want.FileError)
	}
	if strings.Join(got.RuleSetNames, "|") != strings.Join(want.RuleSetNames, "|") {
		t.Errorf("[%s] rule_set_names = %v, want %v", label, got.RuleSetNames, want.RuleSetNames)
	}
	if got.RuleSetVersion != want.RuleSetVersion {
		t.Errorf("[%s] rule_set_version = %q, want %q", label, got.RuleSetVersion, want.RuleSetVersion)
	}
	if len(got.Findings) != len(want.Findings) {
		t.Fatalf("[%s] findings = %d, want %d", label, len(got.Findings), len(want.Findings))
	}
	for i, wf := range want.Findings {
		gf := got.Findings[i]
		if gf.RuleID != wf.RuleID {
			t.Errorf("[%s] finding[%d] rule_id = %q, want %q", label, i, gf.RuleID, wf.RuleID)
			continue
		}
		if gf.RuleName != wf.RuleName {
			t.Errorf("[%s] %s rule_name = %q, want %q", label, gf.RuleID, gf.RuleName, wf.RuleName)
		}
		if gf.ItemCode != wf.ItemCode {
			t.Errorf("[%s] %s item_code = %q, want %q", label, gf.RuleID, gf.ItemCode, wf.ItemCode)
		}
		if gf.Verdict != wf.Verdict {
			t.Errorf("[%s] %s verdict = %q, want %q", label, gf.RuleID, gf.Verdict, wf.Verdict)
		}
		if gf.VerdictLabel != wf.VerdictLabel {
			t.Errorf("[%s] %s verdict_label = %q, want %q", label, gf.RuleID, gf.VerdictLabel, wf.VerdictLabel)
		}
		if gf.Detail != wf.Detail {
			t.Errorf("[%s] %s detail:\n  got  %q\n  want %q", label, gf.RuleID, gf.Detail, wf.Detail)
		}
		if gf.Advice != wf.Advice {
			t.Errorf("[%s] %s advice:\n  got  %q\n  want %q", label, gf.RuleID, gf.Advice, wf.Advice)
		}
	}
	// 汇总层
	gs := got.Summarize()
	for _, k := range []string{"pass", "partial", "fail", "not_found", "error", "total"} {
		if gs[k] != want.Summary[k] {
			t.Errorf("[%s] summary.%s = %d, want %d", label, k, gs[k], want.Summary[k])
		}
	}
}

// TestTechCheckParity A1/A2/A4 配置基线/账号权限/日志核查全量对等。
func TestTechCheckParity(t *testing.T) {
	golden := loadTechCheckGolden(t)
	rulesDir := "../../../rules"
	for _, entry := range golden.Entries {
		if entry.Kind != "run_check" {
			continue
		}
		got := RunCheckFile("../../testdata/golden/"+entry.File, rulesDir)
		assertResultParity(t, entry.File, got, &entry.Result)
	}
}

// TestTLSCertParity A3 证书/握手/x509 文本检测对等（now 取 golden 生成日）。
func TestTLSCertParity(t *testing.T) {
	golden := loadTechCheckGolden(t)
	now, err := time.Parse("2006-01-02", golden.GeneratedOn)
	if err != nil {
		t.Fatalf("golden generated_on: %v", err)
	}
	for _, entry := range golden.Entries {
		if entry.Kind != "run_check_tls" {
			continue
		}
		got := RunCheckTLS("../../testdata/golden/"+entry.File, now)
		assertResultParity(t, entry.File, got, &entry.Result)
	}
}

// TestTechCheckEnginesRegistered 三引擎经注册表可发现并可运行。
func TestTechCheckEnginesRegistered(t *testing.T) {
	reg := engines.NewRegistry()
	if err := reg.Register(&TechCheckFileEngine{RulesDir: "../../../rules"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(&SensitiveSampleEngine{RulesDir: pythonRules}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(&CertInspectEngine{}); err != nil {
		t.Fatal(err)
	}
	specs := reg.List(engines.LayerA)
	if len(specs) != 3 {
		t.Fatalf("layer_a engines = %d, want 3", len(specs))
	}
	eng, gerr := reg.Get("tech_check_file")
	if gerr != nil {
		t.Fatal(gerr)
	}
	res, rerr := eng.Run(engines.RunContext{
		Target: "../../testdata/golden/tc_mysql.cnf",
	})
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(res.Findings) == 0 {
		t.Error("tech_check_file via registry returned no findings")
	}
}
