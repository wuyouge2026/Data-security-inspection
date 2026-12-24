package reportgen

import "strings"

// GB/T 45577-2025 报告结构数据（源自 Python 版 report_templates/
// data_security_report_template.py，附录 B of DSRA-PLAN-2026-001）。
// 章节装配与 OOXML 序列化分离：本文件只定义"报告里有什么"。

// ReportInfo 报告封面信息
type ReportInfo struct {
	Title        string
	Organization string
}

// AssessmentBasis 固定评估依据清单（与 Python 模板一致）
var AssessmentBasis = []string{
	"《中华人民共和国网络安全法》",
	"《中华人民共和国数据安全法》",
	"《中华人民共和国个人信息保护法》",
	"《数据安全风险评估管理办法》",
	"GB/T 45577《数据安全技术 数据安全风险评估方法》",
	"《网络安全标准实践指南 — 网络数据安全风险评估实施指引》",
	"GB/T 35273《信息安全技术 个人信息安全规范》",
	"GB/T 22239《信息安全技术 网络安全等级保护基本要求》",
}

// TableOfContents 章节目录（前置件 + 10 章 + 附录 A/B）
var TableOfContents = []struct{ Chapter, Page string }{
	{"报告封面", "I"},
	{"目录", "II"},
	{"声明", "III"},
	{"基本信息表", "IV"},
	{"1 评估概述", "1"},
	{"2 评估工作开展情况", "2"},
	{"3 网络数据和网络数据处理活动识别", "3"},
	{"4 网络数据安全风险识别", "4"},
	{"5 安全事件情况", "5"},
	{"6 关键业务和供应链网络安全情况", "6"},
	{"7 风险分析与评价", "7"},
	{"8 风险处置建议", "8"},
	{"9 评估结论", "9"},
	{"10 签字确认", "10"},
	{"附录A 数据安全风险源清单", "11"},
	{"附录B 数据安全风险清单", "12"},
}

// Disclaimer 声明模板
const Disclaimer = "本报告是 [XX 单位] 的数据安全风险评估报告。评估结论依据被评估方当时的安全状态作出。"

// BasicInfoField 基本信息表字段（键与 Python 模板 BASIC_INFO 一致）
var BasicInfoFields = []string{
	"被评估方_单位名称",
	"被评估方_统一社会信用代码",
	"被评估方_单位地址",
	"被评估方_邮政编码",
	"联系人_姓名",
	"联系人_职务职称",
	"联系人_联系方式",
	"联系人_所属部门",
	"网络数据安全负责人",
}

// RiskRow 风险分析表行（第 7 章 / 附录 B 共用数据源）
type RiskRow struct {
	Index      int
	Name       string
	HazardName string // 危害程度名称（低/中/较高/高/很高）
	Likelihood string // 发生可能性名称（低/中/高）
	Score      int    // 乘积法得分 1-25
	Level      string // 标准等级（重大/高/中/低/轻微）
}

// BuildGoldenPages 装配 P0-S1 验证用关键页：
// 封面 → 目录 → 声明 → 基本信息表 → 7 风险分析与评价（表格） → 附录B 风险清单。
func BuildGoldenPages(info ReportInfo, basicInfo map[string]string, risks []RiskRow) *Doc {
	d := NewDoc()

	// 封面
	d.AddCentered(info.Title, 26, true)
	d.AddCentered(info.Organization, 16, false)
	d.AddCentered("依据 GB/T 45577-2025", 12, false)

	// 目录
	d.AddHeading("目录", 1)
	for _, t := range TableOfContents {
		d.AddParagraph(t.Chapter + "  ……  " + t.Page)
	}

	// 声明
	d.AddHeading("声明", 1)
	for _, line := range splitLines(Disclaimer) {
		d.AddParagraph(line)
	}
	d.AddHeading("评估依据", 2)
	for _, b := range AssessmentBasis {
		d.AddParagraph(b)
	}

	// 基本信息表
	d.AddHeading("基本信息表", 1)
	infoRows := make([][]string, 0, len(BasicInfoFields))
	for _, f := range BasicInfoFields {
		infoRows = append(infoRows, []string{f, basicInfo[f]})
	}
	d.AddTable([]string{"项目", "内容"}, infoRows, []int{3200, 5000})

	// 第 7 章 风险分析与评价
	d.AddHeading("7 风险分析与评价", 1)
	d.AddParagraph("风险等级按 GB/T 45577-2025 第 9.3 节定性矩阵评定，乘积法得分（附录 D.3，R=σ×V）作为量化参考。")
	riskRows := make([][]string, 0, len(risks))
	for _, r := range risks {
		riskRows = append(riskRows, []string{
			itoa(r.Index), r.Name, r.HazardName, r.Likelihood,
			itoa(r.Score), r.Level,
		})
	}
	d.AddTable(
		[]string{"序号", "风险名称", "危害程度", "发生可能性", "风险得分", "风险等级"},
		riskRows, []int{700, 2600, 1100, 1200, 1000, 1000},
	)

	// 附录 B 数据安全风险清单
	d.AddHeading("附录B 数据安全风险清单", 1)
	listRows := make([][]string, 0, len(risks))
	for _, r := range risks {
		listRows = append(listRows, []string{itoa(r.Index), r.Name, r.Level})
	}
	d.AddTable([]string{"序号", "风险名称", "等级"}, listRows, []int{700, 4400, 1300})

	return d
}

// splitLines 按句号/分号粗分行（P0 原型仅满足段落布局验证）。
func splitLines(s string) []string {
	var out []string
	cur := strings.Builder{}
	for _, r := range s {
		cur.WriteRune(r)
		if r == '。' || r == '；' || r == ',' {
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		}
	}
	if strings.TrimSpace(cur.String()) != "" {
		out = append(out, strings.TrimSpace(cur.String()))
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
