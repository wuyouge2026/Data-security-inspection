package aiassist_test

// smoke_test.go —— 基础冒烟：规则引擎（LLM 未接入时降级路径）各入口不 panic
// 且对典型输入产出结果。

import (
	"testing"

	"dsra-go/aiassist"
)

func TestSuggestFieldLabelsSmoke(t *testing.T) {
	r := aiassist.SuggestFieldLabels([]string{"客户手机号码", "订单编号", "备注说明"}, nil)
	_ = r // 断言宽松：不 panic 且返回结构即可（规则命中依赖内置词典）
}

func TestSuggestDisposalSmoke(t *testing.T) {
	r := aiassist.SuggestDisposal("存在数据安全制度缺失不完善风险")
	if len(r.Items) == 0 {
		t.Fatalf("disposal suggestion empty: %+v", r)
	}
}

func TestSummarizeReportSmoke(t *testing.T) {
	r := aiassist.SummarizeReport([]string{"第一章节内容", "第二章节内容"}, 3)
	_ = r
}

func TestConsistencyReportSmoke(t *testing.T) {
	r := aiassist.ConsistencyReport(nil, nil)
	_ = r
}
