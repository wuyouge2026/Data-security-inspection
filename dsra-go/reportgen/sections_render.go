package reportgen

// sections_render.go —— WP8：类型化报告渲染（section 数据 → Doc/PDF 双序列化）。

// TableSpec 表格规格。
type TableSpec struct {
	Headers []string
	Rows    [][]string
}

// DocSection 章节（标题 + 段落 + 可选表格）。
type DocSection struct {
	Heading    string
	Paragraphs []string
	Table      *TableSpec
}

// RenderSectionsDoc 渲染 sections 到 Doc（DOCX）。
func RenderSectionsDoc(sections []DocSection) *Doc {
	d := NewDoc()
	for _, s := range sections {
		d.AddPageBreak()
		d.AddHeading(s.Heading, 1)
		for _, p := range s.Paragraphs {
			d.AddParagraph(p)
		}
		if s.Table != nil {
			d.AddTable(s.Table.Headers, s.Table.Rows, evenWidths(len(s.Table.Headers)))
		}
	}
	return d
}

// evenWidths 等分列宽。
func evenWidths(n int) []int {
	if n <= 0 {
		return nil
	}
	w := 9638 / n
	out := make([]int, n)
	for i := range out {
		out[i] = w
	}
	return out
}
