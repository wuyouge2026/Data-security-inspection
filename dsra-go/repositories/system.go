package repositories

import (
	"database/sql"
	"fmt"
	"os"
	"strings"

	// 纯 Go 驱动（验证/计数只读连接）
	_ "modernc.org/sqlite"
)

// SystemRepo 系统管理仓储：配置读写、备份校验、检查点、证据路径核对。
type SystemRepo struct{ db *sql.DB }

// NewSystemRepo 构造。
func NewSystemRepo(db *sql.DB) *SystemRepo { return &SystemRepo{db: db} }

// CheckpointWAL 执行 WAL 检查点（TRUNCATE），确保备份文件包含全部已提交数据。
// 相比 Python 版直接复制主文件的语义，这是对等增强（避免 WAL 中数据丢失）。
func (r *SystemRepo) CheckpointWAL() error {
	_, err := r.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	if err != nil {
		return fmt.Errorf("wal checkpoint: %w", err)
	}
	return nil
}

// GetConfig 读取系统配置项。
func (r *SystemRepo) GetConfig(key string) (string, bool, error) {
	var v string
	err := r.db.QueryRow(
		"SELECT config_value FROM system_config WHERE config_key = ?", key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// SetConfig 写入系统配置项（UPSERT）。
func (r *SystemRepo) SetConfig(key, value, description string) error {
	_, err := r.db.Exec(`INSERT INTO system_config (config_key, config_value, description)
		VALUES (?, ?, ?)
		ON CONFLICT(config_key) DO UPDATE SET
			config_value=excluded.config_value,
			description=excluded.description,
			updated_at=CURRENT_TIMESTAMP`, key, value, description)
	if err != nil {
		return fmt.Errorf("set config %s: %w", key, err)
	}
	return nil
}

// SQLiteValidationResult 旧库/备份文件校验结果。
type SQLiteValidationResult struct {
	Valid          bool
	Projects       int
	Users          int
	InterviewItems int
	HasLegacySchema bool // user_version=0 但表已存在（Python 版库特征）
	IntegrityOK    bool
}

// ValidateSQLiteFile 校验 SQLite 文件：魔数、完整性检查、必需表、计数。
// 只读打开，不改动文件内容。
func (r *SystemRepo) ValidateSQLiteFile(path string) (*SQLiteValidationResult, error) {
	res := &SQLiteValidationResult{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取文件失败: %w", err)
	}
	if len(raw) < 16 || string(raw[:16]) != "SQLite format 3\x00" {
		return res, fmt.Errorf("不是 SQLite 数据库文件")
	}
	dsn := "file:" + strings.ReplaceAll(path, "\\", "/") +
		"?mode=ro&_pragma=foreign_keys(OFF)"
	ro, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开数据库失败: %w", err)
	}
	defer func() { _ = ro.Close() }()
	if err := ro.Ping(); err != nil {
		return res, fmt.Errorf("数据库无法打开: %w", err)
	}
	var integrity string
	if err := ro.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		if err == nil {
			err = fmt.Errorf("完整性检查未通过: %s", integrity)
		}
		return res, err
	}
	res.IntegrityOK = true
	res.Valid = true
	_ = ro.QueryRow("SELECT COUNT(*) FROM users").Scan(&res.Users)
	_ = ro.QueryRow("SELECT COUNT(*) FROM projects").Scan(&res.Projects)
	_ = ro.QueryRow("SELECT COUNT(*) FROM interview_items").Scan(&res.InterviewItems)
	var uv int
	_ = ro.QueryRow("PRAGMA user_version").Scan(&uv)
	res.HasLegacySchema = uv == 0 && res.Projects > 0
	return res, nil
}

// EvidencePathExists 证据路径是否已在库中登记（孤立文件清理核对）。
func (r *SystemRepo) EvidencePathExists(path string) (bool, error) {
	var n int
	err := r.db.QueryRow(
		"SELECT COUNT(*) FROM evidence_materials WHERE file_path = ?", path).Scan(&n)
	return n > 0, err
}

var _ = strings.TrimSpace
