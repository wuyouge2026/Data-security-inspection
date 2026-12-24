package layera

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"dsra-go/engines"
)

// goldenGolden 与 gen_sensitive_fixture.py 产出的 sensitive_scan.json 对应。
type goldenScan struct {
	FileSHA256 string            `json:"file_sha256"`
	FileName   string            `json:"file_name"`
	Patterns   []goldenPattern   `json:"patterns"`
	Tokens     map[string]string `json:"tokens"`
}

type goldenPattern struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	ItemCode  string   `json:"item_code"`
	Hits      int      `json:"hits"`
	FirstLine int      `json:"first_line"`
	LastLine  int      `json:"last_line"`
	Samples   []string `json:"samples"`
	Verdict   string   `json:"verdict"`
}

const (
	fixtureCSV   = "../../testdata/golden/sensitive_sample.csv"
	fixtureJSON  = "../../testdata/golden/sensitive_scan.json"
	pythonRules  = "../../../rules" // 直接使用 Python 版规则文件（含 EMAIL 停用项）
)

func loadGoldenScan(t *testing.T) goldenScan {
	t.Helper()
	data, err := os.ReadFile(fixtureJSON)
	if err != nil {
		t.Fatalf("missing golden fixture (run scripts/gen_sensitive_fixture.py): %v", err)
	}
	var g goldenScan
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatalf("parse golden: %v", err)
	}
	return g
}

// TestScanFileParity 敏感扫描引擎与 Python 版逐字段对等：
// 每模式 hits / 首末行号 / 脱敏样例 / 判定 + 文件 SHA256。
func TestScanFileParity(t *testing.T) {
	golden := loadGoldenScan(t)
	res, err := ScanFile(fixtureCSV, pythonRules)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if res.FileHash != golden.FileSHA256 {
		t.Errorf("file hash mismatch:\n got %s\nwant %s", res.FileHash, golden.FileSHA256)
	}
	if res.FileError != "" {
		t.Errorf("unexpected file error: %s", res.FileError)
	}
	if len(res.Outcomes) != len(golden.Patterns) {
		t.Fatalf("pattern count = %d, want %d", len(res.Outcomes), len(golden.Patterns))
	}
	for i, gp := range golden.Patterns {
		got := res.Outcomes[i]
		if got.PatternID != gp.ID {
			t.Errorf("pattern[%d] id = %s, want %s", i, got.PatternID, gp.ID)
			continue
		}
		if got.Hits != gp.Hits {
			t.Errorf("[%s] hits = %d, want %d", gp.ID, got.Hits, gp.Hits)
		}
		if got.FirstLine != gp.FirstLine {
			t.Errorf("[%s] first_line = %d, want %d", gp.ID, got.FirstLine, gp.FirstLine)
		}
		if got.LastLine != gp.LastLine {
			t.Errorf("[%s] last_line = %d, want %d", gp.ID, got.LastLine, gp.LastLine)
		}
		if got.Verdict != gp.Verdict {
			t.Errorf("[%s] verdict = %s, want %s", gp.ID, got.Verdict, gp.Verdict)
		}
		if strings.Join(got.Samples, "|") != strings.Join(gp.Samples, "|") {
			t.Errorf("[%s] samples mismatch:\n got %v\nwant %v", gp.ID, got.Samples, gp.Samples)
		}
	}
}

// TestScanFileParityRunTwice 幂等：重复扫描结果一致（无状态泄漏）。
func TestScanFileParityRunTwice(t *testing.T) {
	r1, err := ScanFile(fixtureCSV, pythonRules)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := ScanFile(fixtureCSV, pythonRules)
	if err != nil {
		t.Fatal(err)
	}
	for i := range r1.Outcomes {
		if r1.Outcomes[i].Hits != r2.Outcomes[i].Hits {
			t.Errorf("second scan diverges at %s", r1.Outcomes[i].PatternID)
		}
	}
}

// TestEngineContractThroughRegistry 引擎契约贯通：注册 → Run → findings。
func TestEngineContractThroughRegistry(t *testing.T) {
	reg := engines.NewRegistry()
	eng := &SensitiveSampleEngine{RulesDir: pythonRules}
	if err := reg.Register(eng); err != nil {
		t.Fatal(err)
	}
	got, err := reg.Get("sensitive_sample_scan")
	if err != nil {
		t.Fatal(err)
	}
	spec := got.Spec()
	if spec.Layer != engines.LayerA || spec.RequiresAuth {
		t.Errorf("spec = %+v", spec)
	}
	res, err := got.Run(engines.RunContext{Target: fixtureCSV})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 6 {
		t.Fatalf("findings = %d, want 6（规则 1.2.0 新增 3 模式）", len(res.Findings))
	}
	partial := 0
	for _, f := range res.Findings {
		if f.Verdict == engines.VerdictPartial {
			partial++
		}
		if f.ItemCode == "" {
			t.Errorf("[%s] item_code empty（题项溯源缺失）", f.RuleID)
		}
	}
	if partial == 0 {
		t.Error("expected at least one partial verdict on planted sample")
	}
}

// TestValidators 校验器单元：身份证/银行卡边界（用夹具确定性构造）。
func TestValidators(t *testing.T) {
	golden := loadGoldenScan(t)
	id1, id2 := golden.Tokens["id1"], golden.Tokens["id2"]
	if !validateIDCard(id1) {
		t.Errorf("generated idcard rejected: %s", id1)
	}
	if !validateIDCard(id2) {
		t.Errorf("generated X-ending idcard rejected: %s", id2)
	}
	// 确定性非法：将校验位改为不同的确定值
	bad := id1[:17] + string(rune('0'+(int(id1[17]-'0')+1)%10))
	if id1[17] == 'X' {
		bad = id1[:17] + "0"
	}
	if validateIDCard(bad) {
		t.Errorf("wrong check digit accepted: %s", bad)
	}
	if !luhnValid(golden.Tokens["bank16"]) {
		t.Error("generated luhn bankcard rejected")
	}
	if !luhnValid("79927398713") {
		t.Error("luhn reference number rejected")
	}
	if luhnValid("79927398714") {
		t.Error("luhn invalid accepted")
	}
}

// TestLooseDecode 宽松编码：BOM/GBK/latin-1 分支。
func TestLooseDecode(t *testing.T) {
	bomID := append([]byte{0xef, 0xbb, 0xbf}, []byte("身份证")...)
	if got := readTextLoose(bomID); got != "身份证" {
		t.Errorf("utf-8-sig decode = %q", got)
	}
	// "身份证" 的 GBK 编码
	gbkID := []byte{0xC9, 0xED, 0xB7, 0xDD, 0xD6, 0xA4}
	if got := readTextLoose(gbkID); got != "身份证" {
		t.Errorf("gbk decode = %q", got)
	}
	// 0x81 0x40 组合在 GBK 中非法（0x40 起始合法区间实为 0x40-0xFE，0x40 合法）；
	// 使用确定非法的 0xFF 单字节 → strict 失败 → latin-1
	if got := readTextLoose([]byte{0xFF}); got != "\u00FF" {
		t.Errorf("latin-1 fallback = %q", got)
	}
}
