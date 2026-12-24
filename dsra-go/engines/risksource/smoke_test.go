package risksource_test

// smoke_test.go —— 基础冒烟：风险源知识库加载 + 建议（真实 rules/ 目录）。

import (
	"testing"

	"dsra-go/engines/risksource"
)

func TestLoadAndSuggestSmoke(t *testing.T) {
	kb, err := risksource.Load("../../rules")
	if err != nil {
		t.Skipf("rules 目录不可用（跳过）: %v", err)
	}
	out := risksource.Suggest(risksource.SuggestInput{
		AssetType: "数据库",
		Activity:  "个人信息处理",
		Keywords:  []string{"弱口令", "日志未开启"},
	}, kb)
	_ = out // 断言宽松：不 panic 即可（命中依赖规则库内容）
}
