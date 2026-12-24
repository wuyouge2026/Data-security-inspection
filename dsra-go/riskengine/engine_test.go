package riskengine

import (
	"encoding/json"
	"os"
	"testing"
)

// TestGoldenMatrixStandard 标准定性矩阵：与 Python risk_engine.py 逐格对等
// （黄金样例 testdata/golden/risk_matrix.json 由 Python 侧生成）。
func TestGoldenMatrixStandard(t *testing.T) {
	golden := loadGolden(t)
	for _, row := range golden.Standard {
		// row = [hazard, likelihood, level]
		h, l := int(row[0].(float64)), int(row[1].(float64))
		want := row[2].(string)
		got := ClassifyStandard(h, l)
		if got != want {
			t.Errorf("standard(%d,%d) = %q, want %q", h, l, got, want)
		}
	}
}

// TestGoldenMatrixMultiplication 乘积法 1-25：得分与等级全组合对等。
func TestGoldenMatrixMultiplication(t *testing.T) {
	golden := loadGolden(t)
	for _, row := range golden.Multiplication {
		// row = [hazard, likelihood, score, level]
		h, l := int(row[0].(float64)), int(row[1].(float64))
		wantScore := int(row[2].(float64))
		wantLevel := row[3].(string)
		gotScore, gotLevel := AssessRisk(h, l)
		if gotScore != wantScore || gotLevel != wantLevel {
			t.Errorf("assess(%d,%d) = (%d,%q), want (%d,%q)",
				h, l, gotScore, gotLevel, wantScore, wantLevel)
		}
	}
}

// TestClampBankersRounding 复刻 Python round() 银行家舍入：2.5→2，3.5→4。
func TestClampBankersRounding(t *testing.T) {
	if got := Clamp(2.5, HazardMin, HazardMax); got != 2 {
		t.Errorf("Clamp(2.5) = %d, want 2 (banker's rounding)", got)
	}
	if got := Clamp(3.5, HazardMin, HazardMax); got != 4 {
		t.Errorf("Clamp(3.5) = %d, want 4 (banker's rounding: 3.5 → nearest even = 4)", got)
	}
	if got := Clamp(0.5, HazardMin, HazardMax); got != 1 {
		t.Errorf("Clamp(0.5) below lo → %d, want 1 (clamped to lo)", got)
	}
}

type goldenData struct {
	Standard       [][]any `json:"standard"`
	Multiplication [][]any `json:"multiplication"`
}

func loadGolden(t *testing.T) goldenData {
	t.Helper()
	data, err := os.ReadFile("../testdata/golden/risk_matrix.json")
	if err != nil {
		t.Fatalf("missing golden fixture (run scripts/gen_fixtures.py): %v", err)
	}
	var g goldenData
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatalf("parse golden: %v", err)
	}
	return g
}

// TestParseThreshold 阈值解析：非法/越界（旧百分制遗留）→ 无效。
func TestParseThreshold(t *testing.T) {
	if v, ok := ParseThreshold("15"); !ok || v != 15 {
		t.Errorf("ParseThreshold(15) = %d,%v", v, ok)
	}
	if _, ok := ParseThreshold("70"); ok {
		t.Error("ParseThreshold(70) 应因超出 1-25 而无效（旧百分制遗留）")
	}
	if _, ok := ParseThreshold("abc"); ok {
		t.Error("ParseThreshold(abc) 应无效")
	}
	h, m := LoadThresholdsDefense(15, 15)
	if h != 15 || m != 6 {
		t.Errorf("defense(high=15): got (%d,%d), want (15,6)", h, m)
	}
	h2, m2 := LoadThresholdsDefense(10, 10)
	if m2 != 9 {
		t.Errorf("defense(high=10): medium=%d, want 9", h2+m2) // high 保持 10
	}
}

// TestStandardNames 级别名称映射。
func TestStandardNames(t *testing.T) {
	if GetHazardLevelName(3) != "较高" {
		t.Errorf("hazard name(3) = %q", GetHazardLevelName(3))
	}
	if GetLikelihoodLevelName(3) != "高" {
		t.Errorf("likelihood name(3) = %q", GetLikelihoodLevelName(3))
	}
}
