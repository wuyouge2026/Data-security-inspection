package core

import (
	"database/sql"
	"os"
	"testing"
)

// TestMigrateFreshDB 全新库：基线迁移建立 27 表并写入 user_version。
func TestMigrateFreshDB(t *testing.T) {
	db := mustOpenTemp(t)
	defer db.Close()
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	v, err := currentUserVersion(db)
	if err != nil || v < 1 {
		t.Fatalf("user_version = %d (err=%v), want >= 1", v, err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n < 27 {
		t.Errorf("tables = %d, want >= 27 (baseline schema)", n)
	}
	// 幂等：重复迁移不报错
	if err := Migrate(db); err != nil {
		t.Fatalf("re-migrate should be no-op: %v", err)
	}
}

// TestOpenPythonLegacyDB 兼容路径：打开 Python 版生成的库（user_version=0 且表已存在），
// 基线迁移应幂等通过（S3 验证项）。
func TestOpenPythonLegacyDB(t *testing.T) {
	src := "../testdata/golden/dsra_python.db"
	if _, err := os.Stat(src); err != nil {
		t.Skipf("missing golden fixture dsra_python.db (run scripts/gen_fixtures.py): %v", err)
	}
	tmp := t.TempDir() + "/legacy.db"
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := MustOpen(tmp)
	if err != nil {
		t.Fatalf("open+migrate python legacy db: %v", err)
	}
	defer db.Close()
	var name string
	if err := db.QueryRow("SELECT username FROM users LIMIT 1").Scan(&name); err != nil {
		t.Fatalf("query legacy user: %v", err)
	}
	if name != "admin" {
		t.Errorf("legacy user = %q, want admin", name)
	}
	// 迁移后 user_version 已设置且数据完好
	v, _ := currentUserVersion(db)
	if v < 1 {
		t.Errorf("user_version after migrate = %d, want >= 1", v)
	}
}

func mustOpenTemp(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	return db
}
