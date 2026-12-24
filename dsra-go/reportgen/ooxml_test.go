package reportgen

import (
	"archive/zip"
	"encoding/xml"
	"os"
	"strings"
	"testing"
)

// TestBuildGoldenPagesDocx P0-S1：装配 GB/T 关键页并校验 OOXML 结构。
func TestBuildGoldenPagesDocx(t *testing.T) {
	doc := BuildGoldenPages(
		ReportInfo{Title: "数据安全风险评估报告", Organization: "测试单位"},
		map[string]string{
			"被评估方_单位名称":     "测试单位",
			"被评估方_统一社会信用代码": "91110000TEST00001X",
			"网络数据安全负责人":     "张三",
		},
		[]RiskRow{
			{1, "数据分类分级制度缺失", "较高", "中", 6, "中"},
			{2, "敏感数据明文存储", "高", "高", 25, "重大"},
			{3, "传输未加密", "中", "低", 2, "轻微"},
		},
	)
	out := "../testdata/output/sample_report.docx"
	if err := os.MkdirAll("../testdata/output", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := doc.Save(out); err != nil {
		t.Fatalf("save docx: %v", err)
	}

	// 1) zip 部件齐备
	r, err := zip.OpenReader(out)
	if err != nil {
		t.Fatalf("open docx zip: %v", err)
	}
	defer r.Close()
	parts := map[string]bool{}
	for _, f := range r.File {
		parts[f.Name] = true
	}
	for _, need := range []string{
		"[Content_Types].xml", "_rels/.rels", "word/document.xml",
		"word/_rels/document.xml.rels", "word/styles.xml",
	} {
		if !parts[need] {
			t.Errorf("missing zip part: %s", need)
		}
	}

	// 2) document.xml 良构（XML 解析通过）
	docXML, err := readZipPart(r, "word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	dec := xml.NewDecoder(strings.NewReader(docXML))
	// 校验整体可解析
	for {
		tok, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("document.xml not well-formed: %v", err)
		}
		_ = tok
	}

	// 3) 结构断言：3 个表格（基本信息/风险分析/附录B）、章节标题、中文字体
	if got := strings.Count(docXML, "<w:tbl>"); got != 3 {
		t.Errorf("tables = %d, want 3", got)
	}
	for _, want := range []string{
		"数据安全风险评估报告", "声明", "基本信息表", "7 风险分析与评价",
		"附录B 数据安全风险清单", "重大", "敏感数据明文存储",
		"GB/T 45577《数据安全技术 数据安全风险评估方法》",
	} {
		if !strings.Contains(docXML, want) {
			t.Errorf("document.xml missing content: %q", want)
		}
	}
	if !strings.Contains(docXML, `w:eastAsia="宋体"`) {
		t.Error("eastAsia font 宋体 missing (中文渲染关键)")
	}
}

func readZipPart(r *zip.ReadCloser, name string) (string, error) {
	for _, f := range r.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				return "", err
			}
			defer rc.Close()
			var b strings.Builder
			buf := make([]byte, 4096)
			for {
				n, err := rc.Read(buf)
				b.Write(buf[:n])
				if err != nil {
					break
				}
			}
			return b.String(), nil
		}
	}
	return "", os.ErrNotExist
}
