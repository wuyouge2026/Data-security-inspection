package repositories

import (
	"path/filepath"
	"testing"

	"database/sql"

	"dsra-go/core"
)

// openTestDB 打开并迁移一个临时测试库。
func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := core.MustOpen(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
