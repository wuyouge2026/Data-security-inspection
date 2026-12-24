package reportgen

import (
	"os"
	"strings"
	"testing"
	"time"
)

// TestSavePDFHeaderDiag 诊断 SaveAssessmentReportPDF 输出头缺失问题。
func TestSavePDFHeaderDiag(t *testing.T) {
	minimal := &AssessmentReport{
		Info:        ReportInfo{Title: "测试", Organization: "测试单位"},
		BasicInfo:   map[string]string{"被评估方_单位名称": "测试单位"},
		LevelCounts: map[string]int{"重大": 1, "高": 2},
		GeneratedAt: "2026-11-09",
	}
	if FindCJKFont() == "" {
		t.Skip("no CJK font")
	}
	path := "../testdata/output/fpdf_diag.pdf"
	if err := SaveAssessmentReportPDF(minimal, path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	head := string(data)
	if len(head) > 20 {
		head = head[:20]
	}
	t.Logf("first bytes: %q (size=%d)", head, len(data))
	if !strings.HasPrefix(string(data), "%PDF-") {
		t.Errorf("PDF header missing: %q", firstBytes(data))
	}
	_ = time.Now
}
