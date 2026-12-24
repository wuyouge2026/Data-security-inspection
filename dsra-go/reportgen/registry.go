package reportgen

// registry.go —— WP8 AC-021：四类型报告注册（main/tech_check/outbound/disposal）。
// 每类型导出 build_sections(context) 的章节装配（section 数据与序列化分离既有架构）。

import "fmt"

// ReportType 报告类型。
type ReportType string

const (
	ReportMain      ReportType = "main"
	ReportTechCheck ReportType = "tech_check"
	ReportOutbound  ReportType = "outbound"
	ReportDisposal  ReportType = "disposal"
)

// ReportTypeMeta 类型元信息。
type ReportTypeMeta struct {
	Type ReportType `json:"type"`
	Name string     `json:"name"`
}

// ReportTypes 注册表（四类型完整，AC-021）。
var ReportTypes = []ReportTypeMeta{
	{ReportMain, "主报告（GB/T 45577 十章全量）"},
	{ReportTechCheck, "技术核查专项报告"},
	{ReportOutbound, "数据出境专项报告"},
	{ReportDisposal, "风险处置专项报告"},
}

// GetReportType 类型查找。
func GetReportType(t ReportType) (*ReportTypeMeta, error) {
	for _, m := range ReportTypes {
		if m.Type == t {
			return &m, nil
		}
	}
	return nil, fmt.Errorf("未知报告类型: %s", t)
}

// TechCheckSections 技术核查专项报告章节（AC-021：引用 finding item_code，INV-3）。
// findings: [][3]{rule_id, verdict_label, detail}
func TechCheckSections(org string, findings [][]string) []DocSection {
	secs := []DocSection{
		{Heading: "1 评估概述", Paragraphs: []string{
			fmt.Sprintf("本报告对 %s 的技术核查发现进行汇总，核查范围涵盖配置基线、账号权限、敏感数据发现与证书日志检查。", org)}},
		{Heading: "2 核查发现明细", Table: &TableSpec{
			Headers: []string{"规则", "判定", "说明"}, Rows: findings}},
		{Heading: "3 复核说明", Paragraphs: []string{
			"以下发现均为经评估员人工复核确认后的结论；自动判定仅为草稿，未确认项未纳入本报告。"}},
	}
	return secs
}

// OutboundSections 数据出境专项报告章节。
func OutboundSections(org string, outboundRows [][]string) []DocSection {
	return []DocSection{
		{Heading: "1 评估概述", Paragraphs: []string{
			fmt.Sprintf("本报告汇总 %s 的数据出境连接识别结果（GB/T 45577 2-8/8.1/10.1 口径）。", org)}},
		{Heading: "2 出境连接清单", Table: &TableSpec{
			Headers: []string{"源", "目的", "端口", "区域", "应用", "高风险"}, Rows: outboundRows}},
		{Heading: "3 合规建议", Paragraphs: []string{
			"对高风险目的地区与未知归属连接，建议开展数据出境安全评估或申报（重要数据出境）。"}},
	}
}

// DisposalSections 处置专项报告章节。
func DisposalSections(org string, disposalRows [][]string) []DocSection {
	return []DocSection{
		{Heading: "1 评估概述", Paragraphs: []string{
			fmt.Sprintf("本报告汇总 %s 的风险处置建议与整改跟踪状态。", org)}},
		{Heading: "2 处置建议明细", Table: &TableSpec{
			Headers: []string{"风险", "措施", "责任人", "期限", "状态"}, Rows: disposalRows}},
		{Heading: "3 复评要求", Paragraphs: []string{
			"整改完成后应组织复评（复用评估基线对比），并归档整改证据（DSRA-EVI1 加密包）。"}},
	}
}
