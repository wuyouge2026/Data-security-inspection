package repositories

// audit_multi_instance_test.go —— AUD 决策⑥回归：--multi 双实例（两个独立
// *sql.DB 连接池指向同一数据库文件，模拟两个进程）并发写审计链，BEGIN IMMEDIATE
// 保证：① prev_hash 读取在写锁内（不读到同一 prev，无分叉）；② 全链可校验；
// ③ 20 条全部成功落库。

import (
	"database/sql"
	"path/filepath"
	"sync"
	"testing"

	"dsra-go/core"
)

// openTestDBAt 打开并迁移指定路径的数据库（第二实例与首实例共享同一文件）。
func openTestDBAt(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := core.MustOpen(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestDualInstanceAuditChainNoFork(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shared.db")
	dbA := openTestDBAt(t, path)
	dbB := openTestDBAt(t, path)
	auditA := NewAuditRepo(dbA)
	auditB := NewAuditRepo(dbB)
	seedAuditUser(t, dbA)

	var wg sync.WaitGroup
	errs := make([]error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var repo *AuditRepo
			if i%2 == 0 {
				repo = auditA
			} else {
				repo = auditB
			}
			errs[i] = repo.LogOperation(1, "写入", "哈希链", "双实例并发条目", "成功", "127.0.0.1")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("写入 %d 失败（BEGIN IMMEDIATE + busy_timeout 应吸收跨进程争用）: %v", i, err)
		}
	}
	res, err := auditA.VerifyChain()
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.Total != 20 {
		t.Fatalf("双实例并发写后链校验失败（分叉/丢条目）: %+v", res)
	}
	if res, err = auditB.VerifyChain(); err != nil || !res.OK || res.Total != 20 {
		t.Fatalf("实例 B 视角链校验失败: %+v err=%v", res, err)
	}
}
