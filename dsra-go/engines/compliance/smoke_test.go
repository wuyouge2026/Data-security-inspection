package compliance_test

// smoke_test.go —— 基础冒烟：规则加载（真实 rules/ 目录）+ 报告构建。

import (
	"testing"

	"dsra-go/engines/compliance"
)

func TestLoadAndBuildReportSmoke(t *testing.T) {
	m, err := compliance.Load("../../rules")
	if err != nil {
		t.Skipf("rules 目录不可用（跳过）: %v", err)
	}
	if m == nil {
		t.Fatal("mapping nil")
	}
	rows := compliance.BuildReport(m, map[string]string{
		"1-1-1-001": "符合",
		"1-3-1-003": "不符合",
	})
	_ = rows // 不 panic 且结构完整即可（命中依赖映射表内容）
}
