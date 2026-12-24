package core

// db_concurrent_test.go —— 双连接并发写回归（模拟 --multi 双实例）：
// WAL + busy_timeout(5s) 下两个独立连接（各自 MaxOpenConns(1)，对齐生产）
// 并发写同一库，全部成功且无 SQLITE_BUSY 丢失。

import (
	"database/sql"
	"path/filepath"
	"sync"
	"testing"
)

func TestDualConnectionConcurrentWrites(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "multi.db")
	db1, err := MustOpen(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db1.Close()
	if _, err := db1.Exec(`CREATE TABLE probe_w(id INTEGER PRIMARY KEY, v TEXT)`); err != nil {
		t.Fatal(err)
	}
	db2, err := MustOpen(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()

	// 模拟 --multi 双实例：两个独立连接（各自 MaxOpenConns(1)）并发写同一库，
	// WAL + busy_timeout(5s) 下全部成功且无 SQLITE_BUSY 丢失。
	const perWriter = 25
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	writer := func(db *sql.DB) {
		defer wg.Done()
		for i := 0; i < perWriter; i++ {
			if _, err := db.Exec(`INSERT INTO probe_w(v) VALUES (?)`, "x"); err != nil {
				errCh <- err
				return
			}
		}
	}
	wg.Add(2)
	go writer(db1)
	go writer(db2)
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Errorf("concurrent write failed: %v", e)
	}
	var n int
	if err := db1.QueryRow(`SELECT COUNT(*) FROM probe_w`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != perWriter*2 {
		t.Errorf("rows = %d, want %d（并发写不得丢失）", n, perWriter*2)
	}
}
