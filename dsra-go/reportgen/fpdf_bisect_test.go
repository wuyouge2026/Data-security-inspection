package reportgen

import (
	"os"
	"strings"
	"testing"

	"github.com/go-pdf/fpdf"
)

// writeAndCheck：expectHeader=true 断言头存在（显式首页用法）；false 时仅记录已知上游缺陷
// （go-pdf/fpdf v0.9.0 隐式首页缺 %PDF 头）作为回归文档，反向变化时告警可移除。
func writeAndCheck(t *testing.T, name string, expectHeader bool, build func(p *reportPDF)) {
	t.Helper()
	font := FindCJKFont()
	if font == "" {
		t.Skip("no CJK font")
	}
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(18, 16, 18)
	pdf.SetAutoPageBreak(true, 18)
	pdf.AddUTF8Font("SimHei", "", font)
	p := &reportPDF{pdf: pdf, font: font}
	build(p)
	path := "../testdata/output/fpdf_" + name + ".pdf"
	if err := pdf.OutputFileAndClose(path); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ok := strings.HasPrefix(string(data), "%PDF-")
	t.Logf("[%s] size=%d header_ok=%v head=%q", name, len(data), ok, firstBytes(data))
	if expectHeader && !ok {
		t.Errorf("[%s] header missing", name)
	}
	if !expectHeader && ok {
		t.Errorf("[%s] 上游隐式首页缺陷行为已变化（有头了），本回归用例可移除", name)
	}
}

func TestFPdfBisect(t *testing.T) {
	t.Run("base_h1_body", func(t *testing.T) {
		writeAndCheck(t, "base", false, func(p *reportPDF) {
			p.h1("标题")
			p.body("正文内容")
		})
	})
	t.Run("with_footer_alias", func(t *testing.T) {
		writeAndCheck(t, "footer", false, func(p *reportPDF) {
			p.pdf.AliasNbPages("")
			p.pdf.SetFooterFunc(func() {
				p.pdf.SetY(-14)
				p.pdf.SetFont("SimHei", "", 9)
				p.pdf.CellFormat(0, 8, "footer", "", 0, "C", false, 0, "")
			})
			p.h1("标题")
			p.body("正文内容")
		})
	})
	t.Run("with_table", func(t *testing.T) {
		writeAndCheck(t, "table", false, func(p *reportPDF) {
			p.pdfTable([]string{"A", "B"}, [][]string{{"1", "2"}}, []float64{60, 60})
		})
	})
	t.Run("with_barchart", func(t *testing.T) {
		writeAndCheck(t, "barchart", false, func(p *reportPDF) {
			p.barChart(map[string]int{"重大": 1, "高": 2})
		})
	})
	t.Run("with_pagebreak_first", func(t *testing.T) {
		writeAndCheck(t, "pb", true, func(p *reportPDF) {
			p.pageBreak()
			p.h1("标题")
		})
	})
}
