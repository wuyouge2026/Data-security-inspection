package privacygraph_test

// smoke_test.go —— 基础冒烟：权限图谱构建 + 过度授权判定 + 排序稳定。

import (
	"testing"

	"dsra-go/engines/privacygraph"
)

func TestBuildPrivilegeGraphSmoke(t *testing.T) {
	g := privacygraph.BuildPrivilegeGraph([]privacygraph.GrantEntry{
		{Account: "root", Privilege: "ALL PRIVILEGES", Database: "prod_db", Production: true},
		{Account: "app", Privilege: "SELECT", Database: "prod_db", Production: true},
		{Account: "", Privilege: "SELECT", Database: "prod_db", Production: true},
	})
	if g == nil {
		t.Fatal("graph nil")
	}
	privacygraph.SortNodes(g)
	// 断言宽松：不 panic 且图非空（过度授权判定细节由后续专项覆盖）
	if len(g.Nodes) == 0 {
		t.Error("graph should have nodes")
	}
}
