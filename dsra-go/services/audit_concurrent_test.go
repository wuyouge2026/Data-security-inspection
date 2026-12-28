package services

// audit_concurrent_test.go —— 回归：并发审计写入不得破坏哈希链。
// 修复前并发写会让两条日志读到同一 prev_hash，VerifyChain 误报「断裂」，
// 审计证据不可用（误报即失去可信度）。

import (
	"sync"
	"testing"
)

func TestAuditChainConcurrentWrites(t *testing.T) {
	svc := newBundleTestServices(t)
	if err := svc.Bootstrap(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	admin := loginAdmin(t, svc)

	const n = 50
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			svc.Audits.Log(admin.ID, "并发测试", "审计", "并发写入第 %d 条", "成功", "127.0.0.1")
		}(i)
	}
	wg.Wait()

	vc, err := svc.Audits.VerifyChain()
	if err != nil {
		t.Fatal(err)
	}
	if !vc.OK {
		t.Fatalf("concurrent writes broke the audit chain: %+v", vc)
	}
	if vc.Total < n {
		t.Errorf("chain total = %d, want >= %d", vc.Total, n)
	}
}
