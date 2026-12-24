// Package reportgen 是 P0-S1 报告引擎原型：以纯标准库（archive/zip + XML 模板）
// 生成 OOXML docx，复刻 GB/T 45577-2025 报告关键页（封面/声明/基本信息表/
// 第 7 章风险分析表/附录 B 风险清单），用于验证 Go 报告生态可行性
// （开发方案 4.2，决策点 S1）。
//
// 设计约束：
//   - 中文正文统一 rFonts eastAsia=宋体（与 Python 版 python-docx 输出语义对齐）；
//   - 章节装配与 OOXML 序列化分离：sections.go 定义 GB/T 结构，本文件仅做序列化；
//   - 黄金样例验收：Go 生成物经 python-docx 结构断言（跨语言互验）。
package reportgen

import (
	"archive/zip"
	"fmt"
	"os"
	"strings"
)

// Doc 表示一个正在装配的 Word 文档。
type Doc struct {
	body strings.Builder
}

// NewDoc 构造空文档（内置 A4 页面设置）。
func NewDoc() *Doc { return &Doc{} }

// xmlEscape 转义 XML 文本。
func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;", "<", "&lt;", ">", "&gt;",
		"\"", "&quot;", "'", "&apos;",
	)
	return r.Replace(s)
}

type runProp struct {
	bold           bool
	sizePt         int    // 半磅值由调用方换算
	center         bool
	eastAsia       string // 覆盖默认中文字体
	firstLineChars int    // 首行缩进（字符数；GB/T 9704 正文 2 字符）
	lineExactTwips int    // 固定行距（twips；GB/T 9704 每面 22 行 ≈ 28pt = 560）
	noIndent       bool   // 标题顶格（不缩进）
}

func (p runProp) rPrXML() string {
	var b strings.Builder
	b.WriteString("<w:rPr>")
	font := p.eastAsia
	if font == "" {
		font = "宋体"
	}
	b.WriteString(fmt.Sprintf(
		`<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="%s"/>`, font))
	if p.bold {
		b.WriteString(`<w:b/>`)
	}
	if p.sizePt > 0 {
		b.WriteString(fmt.Sprintf(`<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, p.sizePt*2, p.sizePt*2))
	}
	b.WriteString("</w:rPr>")
	return b.String()
}

func paraXML(text string, p runProp, pageBreakBefore bool) string {
	var b strings.Builder
	b.WriteString("<w:p>")
	var jc string
	if p.center {
		jc = `<w:jc w:val="center"/>`
	}
	// GB/T 9704-2012 段落格式：固定行距 28pt（每面 22 行）、正文首行缩进 2 字符
	var spacing, ind string
	if p.lineExactTwips > 0 {
		spacing = fmt.Sprintf(`<w:spacing w:line="%d" w:lineRule="exact" w:before="0" w:after="0"/>`, p.lineExactTwips)
	}
	if p.firstLineChars > 0 {
		ind = fmt.Sprintf(`<w:ind w:firstLineChars="%d" w:firstLine="%d"/>`,
			p.firstLineChars, p.firstLineChars*int(p.sizePt)*10)
	}
	b.WriteString("<w:pPr>" + spacing + ind + jc + "</w:pPr>")
	if pageBreakBefore {
		b.WriteString(`<w:r><w:br w:type="page"/></w:r>`)
	}
	if text != "" {
		b.WriteString("<w:r>" + p.rPrXML() + fmt.Sprintf(`<w:t xml:space="preserve">%s</w:t>`, xmlEscape(text)) + "</w:r>")
	}
	b.WriteString("</w:p>")
	return b.String()
}

// AddParagraph 添加普通段落（GB/T 9704-2012 正文：3号仿宋 16pt、
// 首行缩进 2 字符、固定行距 28pt——每面 22 行）。
func (d *Doc) AddParagraph(text string) {
	d.body.WriteString(paraXML(text, runProp{
		sizePt:         16,
		eastAsia:       "仿宋_GB2312",
		firstLineChars: 2,
		lineExactTwips: 560,
	}, false))
}

// AddCentered 添加居中段落（可选字号与加粗；GB/T 9704 封面大标题为 2号小标宋）。
func (d *Doc) AddCentered(text string, sizePt int, bold bool) {
	d.body.WriteString(paraXML(text, runProp{sizePt: sizePt, bold: bold, center: true,
		eastAsia: "宋体", lineExactTwips: 0}, false)) // 封面不强制 28pt 行距
}

// AddHeading 添加标题（GB/T 9704-2012 结构层次：
// level 1 → 一、3号黑体；level 2 → （一）3号楷体；level 3+ → 1. 3号仿宋加粗。
// 一级顶格，二级及以下首行缩进 2 字符；行距同正文 28pt）。
func (d *Doc) AddHeading(text string, level int) {
	var font string
	bold := true
	switch {
	case level <= 1:
		font = "黑体"
	case level == 2:
		font = "楷体"
	default:
		font = "仿宋_GB2312"
	}
	indent := 0
	if level >= 2 {
		indent = 2
	}
	d.body.WriteString(paraXML(text, runProp{
		sizePt:         16,
		bold:           bold && level > 1, // 黑体/楷体本身自带笔画特征，不再叠加 b
		eastAsia:       font,
		firstLineChars: indent,
		lineExactTwips: 560,
	}, false))
}

// AddPageBreak 添加分页（作为独立段落承载 page break）。
func (d *Doc) AddPageBreak() {
	d.body.WriteString(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`)
}

// AddTable 添加带边框表格；widths 为各列 dxa 宽度（空则自动）。
func (d *Doc) AddTable(headers []string, rows [][]string, widths []int) {
	// 列数与列宽：无显式宽度时按内容宽 9600 dxa 均分（OOXML 必需 w:tblGrid）
	colCount := len(headers)
	if colCount == 0 && len(rows) > 0 {
		colCount = len(rows[0])
	}
	if colCount == 0 {
		return
	}
	colW := make([]int, colCount)
	if len(widths) == colCount {
		copy(colW, widths)
	} else {
		equal := 9600 / colCount
		for i := range colW {
			colW[i] = equal
		}
	}
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="0" w:type="auto"/><w:jc w:val="center"/>`)
	b.WriteString(`<w:tblBorders>` +
		`<w:top w:val="single" w:sz="4" w:space="0" w:color="000000"/>` +
		`<w:left w:val="single" w:sz="4" w:space="0" w:color="000000"/>` +
		`<w:bottom w:val="single" w:sz="4" w:space="0" w:color="000000"/>` +
		`<w:right w:val="single" w:sz="4" w:space="0" w:color="000000"/>` +
		`<w:insideH w:val="single" w:sz="4" w:space="0" w:color="000000"/>` +
		`<w:insideV w:val="single" w:sz="4" w:space="0" w:color="000000"/>` +
		`</w:tblBorders></w:tblPr>`)
	// w:tblGrid（OOXML 必需元素；python-docx 严格校验依赖）
	b.WriteString("<w:tblGrid>")
	for _, w := range colW {
		b.WriteString(fmt.Sprintf(`<w:gridCol w:w="%d"/>`, w))
	}
	b.WriteString("</w:tblGrid>")
	writeRow := func(cells []string, bold bool) {
		b.WriteString("<w:tr>")
		for i, c := range cells {
			w := `<w:tcW w:w="0" w:type="auto"/>`
			if i < len(colW) {
				w = fmt.Sprintf(`<w:tcW w:w="%d" w:type="dxa"/>`, colW[i])
			}
			b.WriteString("<w:tc><w:tcPr>" + w + "</w:tcPr>")
			b.WriteString(paraXML(c, runProp{sizePt: 10, bold: bold}, false))
			b.WriteString("</w:tc>")
		}
		b.WriteString("</w:tr>")
	}
	if len(headers) > 0 {
		writeRow(headers, true)
	}
	for _, r := range rows {
		writeRow(r, false)
	}
	b.WriteString("</w:tbl>")
	// OOXML 要求表格后必须跟随段落
	b.WriteString("<w:p/>")
	d.body.WriteString(b.String())
}

const contentTypesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>`

const rootRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>`

const documentRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`

// stylesXML 最小样式表：默认字体 宋体/Times New Roman + Heading1-3。
const stylesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:docDefaults><w:rPrDefault><w:rPr>
<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="宋体"/>
<w:sz w:val="24"/><w:szCs w:val="24"/>
</w:rPr></w:rPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/>
<w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="32"/><w:szCs w:val="32"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/>
<w:pPr><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="28"/><w:szCs w:val="28"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Normal"><w:name w:val="Normal"/></w:style>
</w:styles>`

const corePropsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
 xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>数据安全风险评估报告</dc:title></cp:coreProperties>`

const appPropsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
 xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
<Application>DSRA-Go</Application></Properties>`

// Save 序列化为 docx（zip 包）并写入路径。
func (d *Doc) Save(path string) error {
	documentXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:body>` + d.body.String() + `<w:sectPr>
<w:pgSz w:w="11906" w:h="16838"/>
<w:pgMar w:top="2098" w:right="1474" w:bottom="1984" w:left="1588" w:header="851" w:footer="720" w:gutter="0"/>
</w:sectPr></w:body></w:document>`

	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	parts := []struct{ name, body string }{
		{"[Content_Types].xml", contentTypesXML},
		{"_rels/.rels", rootRelsXML},
		{"docProps/core.xml", corePropsXML},
		{"docProps/app.xml", appPropsXML},
		{"word/_rels/document.xml.rels", documentRelsXML},
		{"word/styles.xml", stylesXML},
		{"word/document.xml", documentXML},
	}
	for _, p := range parts {
		w, err := zw.Create(p.name)
		if err != nil {
			return fmt.Errorf("zip create %s: %w", p.name, err)
		}
		if _, err := w.Write([]byte(p.body)); err != nil {
			return fmt.Errorf("zip write %s: %w", p.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("zip close: %w", err)
	}
	return f.Close()
}

// BodyXML 返回正文 XML（测试用）。
func (d *Doc) BodyXML() string { return d.body.String() }
