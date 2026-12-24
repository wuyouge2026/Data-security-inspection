package reportgen

import (
	"os"
	"testing"

	"github.com/go-pdf/fpdf"
)

// TestFPdfMinimal 最小复现：fpdf 输出是否含 %PDF 头。
func TestFPdfMinimal(t *testing.T) {
	font := FindCJKFont()
	pdf := fpdf.New("P", "mm", "A4", "")
	if font != "" {
		pdf.AddUTF8Font("SimHei", "", font)
		pdf.SetFont("SimHei", "", 12)
	}
	pdf.AddPage()
	pdf.MultiCell(170, 6, "最小复现测试", "", "L", false)
	path := "../testdata/output/fpdf_minimal.pdf"
	if err := pdf.OutputFileAndClose(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("first 16 bytes: %q", string(data[:min16(len(data))]))
	if len(data) < 5 || string(data[:5]) != "%PDF-" {
		t.Errorf("PDF header missing (first bytes: %q)", firstBytes(data))
	}
}

func min16(n int) int {
	if n < 16 {
		return n
	}
	return 16
}

func firstBytes(data []byte) string {
	n := len(data)
	if n > 16 {
		n = 16
	}
	return string(data[:n])
}
