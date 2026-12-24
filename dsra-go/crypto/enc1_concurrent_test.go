package crypto

// enc1_concurrent_test.go —— 回归：证据密钥并发首用必须产出同一密钥。
// 修复前两个并发方各自生成随机密钥并互相覆盖，输方用它自己的密钥加密落盘，
// 磁盘上却是另一把密钥 → 该证据文件永久无法解密。

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestLoadOrCreateDataKeyConcurrentFirstUse(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, ".evidence_key")
	const n = 32
	keys := make([][]byte, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start // 同一瞬间并发首用
			k, err := LoadOrCreateDataKey(keyPath)
			errs[i], keys[i] = err, k
		}(i)
	}
	close(start)
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d: %v", i, errs[i])
		}
		if len(keys[i]) != dataKeyFileLen {
			t.Fatalf("goroutine %d: key len = %d", i, len(keys[i]))
		}
		if i > 0 && !bytes.Equal(keys[0], keys[i]) {
			t.Fatal("concurrent first use produced DIFFERENT keys → evidence would be undecryptable")
		}
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil || len(raw) != dataKeyFileLen {
		t.Fatalf("key file invalid after concurrent create: len=%d err=%v", len(raw), err)
	}
	if !bytes.Equal(raw, keys[0]) {
		t.Fatal("stored key differs from in-memory keys")
	}
}
