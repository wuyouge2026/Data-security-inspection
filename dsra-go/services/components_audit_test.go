package services

// components_audit_test.go —— AUD-P1-08：组件名白名单（防路径穿越执行任意二进制）。

import (
	"strings"
	"testing"
	"time"
)

func TestRunComponentRejectsTraversalName(t *testing.T) {
	cs := &ComponentService{audit: &AuditService{}}
	for _, bad := range []string{
		`..\..\evil\pkg`, "../../evil/pkg", `C:\temp\pkg`, "/abs/pkg",
		"pkg/extra", "pkg.extra", ".", "..", "",
	} {
		if _, err := cs.RunComponent(bad, map[string]any{}, time.Second); err == nil ||
			!strings.Contains(err.Error(), "组件名非法") {
			t.Errorf("组件名 %q 应被白名单拒绝: %v", bad, err)
		}
	}
}
