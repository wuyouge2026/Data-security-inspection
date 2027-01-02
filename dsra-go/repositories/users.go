// Package repositories 是全项目唯一的 SQL 所在地（架构边界规则，开发方案 2.3）。
// 本文件实现用户域：认证、口令、最后登录。
package repositories

import (
	"strings"
	"database/sql"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"dsra-go/crypto"
	"dsra-go/models"
)

// UserRepo 用户仓储。
type UserRepo struct{ db *sql.DB }

// NewUserRepo 构造。
func NewUserRepo(db *sql.DB) *UserRepo { return &UserRepo{db: db} }

// ErrUserNotFound 未找到用户。
var ErrUserNotFound = errors.New("user not found")

func scanUser(row interface{ Scan(...any) error }) (*models.User, error) {
	u := &models.User{}
	var createdAt, lastLogin sql.NullTime
	var isActive sql.NullBool
	var mustChange sql.NullInt64
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role,
		&createdAt, &lastLogin, &isActive, &mustChange); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	if createdAt.Valid {
		u.CreatedAt = &createdAt.Time
	}
	if lastLogin.Valid {
		u.LastLogin = &lastLogin.Time
	}
	u.IsActive = isActive.Valid && isActive.Bool
	u.MustChangePassword = mustChange.Valid && mustChange.Int64 != 0
	return u, nil
}

const userCols = "id, username, password_hash, role, created_at, last_login, is_active, must_change_password"

// GetByUsername 按用户名查询。
func (r *UserRepo) GetByUsername(username string) (*models.User, error) {
	return scanUser(r.db.QueryRow(
		"SELECT "+userCols+" FROM users WHERE username = ?", username))
}

// GetByID 按 ID 查询。
func (r *UserRepo) GetByID(id int64) (*models.User, error) {
	return scanUser(r.db.QueryRow(
		"SELECT "+userCols+" FROM users WHERE id = ?", id))
}

// Create 创建用户（password 为明文，内部 bcrypt 哈希，cost 12 与 Python 一致）。
func (r *UserRepo) Create(username, password, role string) (int64, error) {
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return 0, fmt.Errorf("hash password: %w", err)
	}
	res, err := r.db.Exec(
		"INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
		username, hash, role)
	if err != nil {
		return 0, fmt.Errorf("insert user: %w", err)
	}
	return res.LastInsertId()
}

// Authenticate 登录校验：用户存在、激活、口令匹配（兼容 Python 版任意 cost 哈希）。
func (r *UserRepo) Authenticate(username, password string) (*models.User, error) {
	u, err := r.GetByUsername(username)
	if err != nil {
		return nil, err
	}
	if !u.IsActive {
		return nil, errors.New("用户已被禁用")
	}
	if !crypto.VerifyPassword(password, u.PasswordHash) {
		return nil, errors.New("用户名或密码错误")
	}
	return u, nil
}

// UpdatePassword 自助修改密码（校验旧口令）；成功后清零强制改密标志并删除初始口令文件。
func (r *UserRepo) UpdatePassword(userID int64, oldPassword, newPassword string) error {
	u, err := r.GetByID(userID)
	if err != nil {
		return err
	}
	if !crypto.VerifyPassword(oldPassword, u.PasswordHash) {
		return errors.New("原密码错误")
	}
	hash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if _, err = r.db.Exec(
		"UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
		hash, userID); err != nil {
		return err
	}
	// 改密成功：清理初始口令落盘文件（若存在）
	_ = os.Remove(filepath.Join("data", "initial_admin_password.txt"))
	return nil
}

// TouchLastLogin 更新最后登录时间。
func (r *UserRepo) TouchLastLogin(userID int64) error {
	_, err := r.db.Exec(
		"UPDATE users SET last_login = ? WHERE id = ?", time.Now().UTC(), userID)
	return err
}

// Count 用户数（用于首次启动创建默认管理员）。
func (r *UserRepo) Count() (int, error) {
	var n int
	err := r.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}

// EnsureDefaultAdmin 首次启动创建默认管理员（审计修复 #4）：
// 用户名固定 admin，**口令随机生成**并写入 data/initial_admin_password.txt（0600），
// 置 must_change_password=1 强制首次登录改密；成功改密后该文件自动删除。
// 兼容口径：若环境变量 DSRA_INITIAL_ADMIN_PASSWORD 非空则使用其值（自动化部署场景）。
func (r *UserRepo) EnsureDefaultAdmin() error {
	n, err := r.Count()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	password := os.Getenv("DSRA_INITIAL_ADMIN_PASSWORD")
	generated := false
	if password == "" {
		password, err = generateRandomPassword()
		if err != nil {
			return fmt.Errorf("generate admin password: %w", err)
		}
		generated = true
	} else {
		// AUD-P3：环境变量设定初始口令时显式告警（部署机环境残留会导致已知口令且无文件提示）。
		fmt.Fprintln(os.Stderr, "[警告] 使用环境变量 DSRA_INITIAL_ADMIN_PASSWORD 设定初始管理员口令，请确认部署来源可信")
	}
	// AUD-P2-08：先写口令文件再建用户——写文件失败时不落库，避免
	// “用户已存在但随机口令无载体”的永久锁死（下次启动 Count>0 直接跳过）。
	if generated {
		if werr := os.WriteFile(filepath.Join("data", "initial_admin_password.txt"),
			[]byte("初始管理员密码（首次登录后请立即修改并删除本文件）\nadmin: "+password+"\n"),
			0o600); werr != nil {
			return fmt.Errorf("写入初始口令文件失败（未创建管理员，可重试启动）: %w", werr)
		}
	}
	if _, err := r.CreateWithMustChange("admin", password, "admin", true); err != nil {
		if generated {
			// 建用户失败：回滚口令文件，不留残留凭据载体
			_ = os.Remove(filepath.Join("data", "initial_admin_password.txt"))
		}
		return err
	}
	return nil
}

// generateRandomPassword 生成符合复杂度策略的随机口令（≥12 位，含大小写/数字/特殊字符）。
func generateRandomPassword() (string, error) {
	const upper, lower, digits, special = "ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnpqrstuvwxyz", "23456789", "!@#$%^&*-_"
	pick := func(set string) (byte, error) {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err
		}
		return set[idx.Int64()], nil
	}
	var b []byte
	for _, set := range []string{upper, lower, digits, special} {
		c, err := pick(set)
		if err != nil {
			return "", err
		}
		b = append(b, c)
	}
	const all = upper + lower + digits + special
	for len(b) < 12 {
		c, err := pick(all)
		if err != nil {
			return "", err
		}
		b = append(b, c)
	}
	// Fisher-Yates 洗牌打乱固定前缀
	for i := len(b) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		j := jBig.Int64()
		b[i], b[j] = b[j], b[i]
	}
	return string(b), nil
}

// CreateWithMustChange 创建用户并可置强制改密标志。
func (r *UserRepo) CreateWithMustChange(username, password, role string, mustChange bool) (int64, error) {
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return 0, fmt.Errorf("hash password: %w", err)
	}
	mc := 0
	if mustChange {
		mc = 1
	}
	res, err := r.db.Exec(
		"INSERT INTO users (username, password_hash, role, must_change_password) VALUES (?, ?, ?, ?)",
		username, hash, role, mc)
	if err != nil {
		return 0, fmt.Errorf("insert user: %w", err)
	}
	return res.LastInsertId()
}

// ClearMustChangePassword 改密成功后清零强制改密标志（幂等）。
func (r *UserRepo) ClearMustChangePassword(userID int64) error {
	_, err := r.db.Exec(
		"UPDATE users SET must_change_password = 0 WHERE id = ?", userID)
	return err
}

// 登录失败锁定常量（O11 对齐 Python users.py）。
const (
	loginLockMaxAttempts = 5
	loginLockMinutes     = 5
)

// IsLoginLocked 检查账号是否处于登录失败锁定中（返回是否锁定与提示）。
func (r *UserRepo) IsLoginLocked(username string) (bool, string) {
	var lockedUntil sql.NullString
	err := r.db.QueryRow("SELECT locked_until FROM users WHERE username = ?", username).Scan(&lockedUntil)
	if err != nil || !lockedUntil.Valid || lockedUntil.String == "" {
		return false, ""
	}
		s := strings.TrimSpace(lockedUntil.String)
		var lt time.Time
		var perr error
		// locked_until 兼容三种历史形态（修复 O11 时区缺陷）：
		//  1) RFC3339 带偏移（现行写入形态，RecordLoginFailure 绑定 time.Time，
		//     modernc 对 TIMESTAMP 列落盘带真实偏移）——自描述，优先；
		//  2) 本地格式 "2006-01-02 15:04:05"（legacy 纯字符串写入）——必须
		//     ParseInLocation 按本地时区解析；time.Parse 会把无时区串按 UTC
		//     处理，在 UTC+8 下把 5 分钟锁放大为 8 小时+；
		//  3) "T" 分隔无偏移串——同样按本地时区解析。
		for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
			lt, perr = time.ParseInLocation(layout, s, time.Local)
			if perr == nil {
				break
			}
			if len(s) >= 19 {
				lt, perr = time.ParseInLocation(layout, s[:19], time.Local)
				if perr == nil {
					break
				}
			}
		}
		if perr != nil {
			return false, ""
		}
	if time.Now().Before(lt) {
		remain := int(time.Until(lt).Minutes()) + 1
		return true, fmt.Sprintf("账号已锁定（连续 %d 次登录失败），请约 %d 分钟后重试",
			loginLockMaxAttempts, remain)
	}
	return false, ""
}

// RecordLoginFailure 登录失败累计；达阈值置 locked_until（5 分钟）。
// AUD-P3：改单条原子 UPDATE（failed_attempts+1），并发失败计数不再丢失；
// 计数后回读阈值判定（读窗口极端并发只会多锁一轮，保守安全）。
func (r *UserRepo) RecordLoginFailure(username string) error {
	res, err := r.db.Exec(
		"UPDATE users SET failed_attempts = failed_attempts + 1 WHERE username = ?", username)
	if err != nil {
		return err // 用户不存在：忽略累计
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil // 用户不存在：忽略累计
	}
	var attempts int
	if err := r.db.QueryRow("SELECT failed_attempts FROM users WHERE username = ?", username).Scan(&attempts); err != nil {
		return err
	}
	if attempts >= loginLockMaxAttempts {
		// 绑定 time.Time 而非格式化字符串：locked_until 列声明为 TIMESTAMP，
		// modernc 驱动会把纯本地格式字符串规范化为「本地墙钟+Z（假 UTC）」
		// 落盘，读回后时区语义错乱（UTC+8 下 5 分钟锁变 8 小时+）。
		// time.Time 绑定落盘为带真实偏移的 RFC3339，自描述无歧义。
		until := time.Now().Add(loginLockMinutes * time.Minute)
		_, err = r.db.Exec("UPDATE users SET failed_attempts = 0, locked_until = ? WHERE username = ?",
			until, username)
	} else {
		_, err = r.db.Exec("UPDATE users SET failed_attempts = ? WHERE username = ?", attempts, username)
	}
	return err
}

// ClearLoginFailures 登录成功清零失败计数与锁定。
func (r *UserRepo) ClearLoginFailures(username string) error {
	_, err := r.db.Exec("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?", username)
	return err
}
