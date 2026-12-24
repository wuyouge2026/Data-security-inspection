package services

// audit_fk_test.go —— 回归：登录失败类审计不得因 user_id=0 外键违反而静默丢失。
// 修复前 AuditService.Log(0,…) 直插 operation_logs（user_id NOT NULL + FK），
// 必然约束失败 → 整条日志丢失，登录失败/锁定类安全事件查无审计。

import (
	"strings"
	"testing"

	"dsra-go/repositories"
)

func TestLoginFailureAuditNotLost(t *testing.T) {
	svc := newBundleTestServices(t)
	if err := svc.Bootstrap(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	// 触发登录失败路径（内部 audit.Log(0, …)）
	if _, err := svc.Auth.Login("admin", "definitely-wrong-password", "127.0.0.1"); err == nil {
		t.Fatal("login with wrong password should fail")
	}

	logs, _, err := svc.Audits.Query(repositories.QueryLogQuery{OpType: "登录", Page: 1, PageSize: 200})
	if err != nil {
		t.Fatalf("query logs: %v", err)
	}
	found := false
	for _, l := range logs {
		if strings.Contains(l.OperationResult, "账号或口令错误") || strings.Contains(l.OperationResult, "失败") {
			found = true
		}
	}
	if !found {
		t.Errorf("login-failure audit lost (user_id=0 FK violation); logs: %d entries", len(logs))
	}

	// 哈希链在新写入（含系统账户）后仍完整
	vc, err := svc.Audits.VerifyChain()
	if err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	if !vc.OK {
		t.Errorf("audit chain invalid after system-user log: %+v", vc)
	}
}
