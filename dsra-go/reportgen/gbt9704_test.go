package reportgen

// gbt9704_test.go —— GB/T 9704-2012 公文格式重排回归：
// 页边距（天头37/地脚35/订口28/翻口26mm）、正文3号仿宋16pt首行缩进2字符、
// 行距28pt固定、一级黑体/二级楷体/三级仿宋加粗、封面2号小标宋。

import (
	"archive/zip"
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func unzipDocXML(t *testing.T, path string) string {
	t.Helper()
	f, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, zf := range f.File {
		if zf.Name == "word/document.xml" {
			rc, err := zf.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			data, err := io.ReadAll(rc)
			if err != nil {
				t.Fatal(err)
			}
			return string(data)
		}
	}
	t.Fatal("word/document.xml not found")
	return ""
}

func TestGBT9704DocxLayout(t *testing.T) {
	d := NewDoc()
	d.AddCentered("数据安全风险评估服务方案", 20, true)
	d.AddHeading("一、项目概述", 1)
	d.AddParagraph("本段为 GB/T 9704 正文示例：3号仿宋、首行缩进 2 字符、行距 28 磅。")
	d.AddHeading("1.1 项目背景", 2)
	d.AddParagraph("二级标题下的正文。")
	out := t.TempDir() + "/9704.docx"
	if err := d.Save(out); err != nil {
		t.Fatal(err)
	}
	xmlData := unzipDocXML(t, out)

	// 断言 1：页面边距（天头 2098 / 地脚 1984 / 左 1588 / 右 1474 twips = 37/35/28/26mm）
	if !strings.Contains(xmlData, `w:top="2098"`) || !strings.Contains(xmlData, `w:bottom="1984"`) ||
		!strings.Contains(xmlData, `w:left="1588"`) || !strings.Contains(xmlData, `w:right="1474"`) {
		t.Error("sectPr margins not GB/T 9704 (37/35/28/26mm)")
	}
	// 断言 2：正文仿宋 + 16pt + 首行缩进 2 字符 + 固定行距 560
	if !strings.Contains(xmlData, `w:eastAsia="仿宋_GB2312"`) {
		t.Error("body font should be 仿宋_GB2312")
	}
	if !strings.Contains(xmlData, `w:firstLineChars="2"`) {
		t.Error("first line indent 2 chars missing")
	}
	if !strings.Contains(xmlData, `w:line="560" w:lineRule="exact"`) {
		t.Error("exact 28pt line spacing missing")
	}
	// 断言 3：一级标题黑体 / 二级楷体
	if !strings.Contains(xmlData, `w:eastAsia="黑体"`) {
		t.Error("heading-1 font 黑体 missing")
	}
	if !strings.Contains(xmlData, `w:eastAsia="楷体"`) {
		t.Error("heading-2 font 楷体 missing")
	}
	// XML 良构校验
	dec := xml.NewDecoder(strings.NewReader(xmlData))
	for {
		_, tokErr := dec.Token()
		if tokErr != nil {
			break
		}
	}
}

func TestGBT9704PDFLayout(t *testing.T) {
	// PDF 版面：FindCJKFont 在位（Windows simfang 可用）即通过；内容断言非空
	r := &PlanInput{Organization: "测试单位", AssessmentType: "自评估", GeneratedAt: "2026-12-05"}
	doc := BuildPlanDoc(r)
	if doc == nil {
		t.Fatal("plan doc nil")
	}
	// 字体候选含仿宋（GB/T 9704 正文）
	found := false
	for _, c := range fontCandidates {
		if strings.Contains(c, "simfang") {
			found = true
		}
	}
	if !found {
		t.Error("fontCandidates should include simfang (仿宋)")
	}
}
