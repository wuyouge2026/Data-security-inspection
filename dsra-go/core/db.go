// Package core 提供数据库连接管理与 schema 迁移（开发方案 P1）。
//
// 设计约束（对应 Python 版既定语义）：
//   - 单写者：MaxOpenConns(1)，WAL 模式，外键开启，busy_timeout 防锁；
//   - 迁移以 PRAGMA user_version 记录版本，顺序执行 migrations/*.sql；
//   - 基线迁移（0001_baseline.sql）使用 IF NOT EXISTS，对全新库与
//     既有 Python 版库（user_version=0 且表已存在）均幂等——这是
//     "打开旧 Python 库并升级"的兼容路径（开发方案 3.2 / S3）。
package core

import (
	"database/sql"
	"fmt"

	// 纯 Go SQLite 驱动（无 cgo），驱动名 "sqlite"
	_ "modernc.org/sqlite"
)

// Open 按 DSRA 语义打开 SQLite 数据库。
func Open(path string) (*sql.DB, error) {
	dsn := fmt.Sprintf(
		"file:%s?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)",
		path,
	)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	// 单写者原则：整个应用共享一个连接（对齐 Python 版单连接语义）
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite %s: %w", path, err)
	}
	return db, nil
}
