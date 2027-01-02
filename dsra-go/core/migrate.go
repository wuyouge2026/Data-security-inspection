package core

import (
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type migration struct {
	version int
	name    string
	script  string
}

// loadMigrations 解析 migrations/NNN_name.sql，按版本号升序返回。
func loadMigrations() ([]migration, error) {
	entries, err := fs.Glob(migrationsFS, "migrations/*.sql")
	if err != nil {
		return nil, fmt.Errorf("glob migrations: %w", err)
	}
	var ms []migration
	for _, e := range entries {
		base := e[strings.LastIndex(e, "/")+1:]
		verStr := strings.SplitN(base, "_", 2)[0]
		ver, err := strconv.Atoi(verStr)
		if err != nil {
			return nil, fmt.Errorf("migration %s: bad version prefix %q: %w", base, verStr, err)
		}
		data, err := migrationsFS.ReadFile(e)
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", e, err)
		}
		ms = append(ms, migration{version: ver, name: base, script: string(data)})
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].version < ms[j].version })
	return ms, nil
}

func currentUserVersion(db *sql.DB) (int, error) {
	var v int
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return 0, fmt.Errorf("read user_version: %w", err)
	}
	return v, nil
}

func setUserVersion(db *sql.DB, v int) error {
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", v)); err != nil {
		return fmt.Errorf("set user_version=%d: %w", v, err)
	}
	return nil
}

// Migrate 将数据库 schema 升级到最新版本。幂等：已应用版本自动跳过。
func Migrate(db *sql.DB) error {
	current, err := currentUserVersion(db)
	if err != nil {
		return err
	}
	ms, err := loadMigrations()
	if err != nil {
		return err
	}
	for _, m := range ms {
		if m.version <= current {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("migration %s: begin: %w", m.name, err)
		}
		if err := execMigrationScript(tx, m.script); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %s: exec: %w", m.name, err)
		}
		// AUD-P2-15：user_version 在同一事务内写入——Commit 后崩溃不再重放迁移
		//（PRAGMA user_version 在 SQLite 中是事务性的）。
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", m.version)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %s: set user_version: %w", m.name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migration %s: commit: %w", m.name, err)
		}
		current = m.version
	}
	return nil
}

// MustOpen 打开并迁移，测试与入口的便捷封装。
func MustOpen(path string) (*sql.DB, error) {
	db, err := Open(path)
	if err != nil {
		return nil, err
	}
	if err := Migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}


// splitSQLStatements 剥离 "--" 注释行后按 ";" 分割语句（语句内含注释时保持完整）。
func splitSQLStatements(script string) []string {
	var lines []string
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") {
			continue
		}
		lines = append(lines, line)
	}
	var out []string
	for _, stmt := range strings.Split(strings.Join(lines, "\n"), ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt != "" {
			out = append(out, stmt)
		}
	}
	return out
}

// execMigrationScript 逐语句执行迁移脚本。
// 容忍 "duplicate column name"（旧 Python 库升级路径：O15 哈希链列可能已存在），
// 其余错误向上返回并回滚整个迁移事务。
func execMigrationScript(tx *sql.Tx, script string) error {
	for _, stmt := range splitSQLStatements(script) {
		if stmt == "" {
			continue
		}
		if _, err := tx.Exec(stmt); err != nil {
			if strings.Contains(err.Error(), "duplicate column name") {
				continue // 列已存在（旧库升级），幂等跳过
			}
			return err
		}
	}
	return nil
}
