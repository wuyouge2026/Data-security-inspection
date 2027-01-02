package services

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"unicode"

	"dsra-go/models"
	"dsra-go/repositories"
)

// ---------------------------------------------------------------------------
// 审计服务（埋点由各服务显式调用；审计失败不阻断业务，仅回传错误信息）
// ---------------------------------------------------------------------------

// AuditService 操作日志服务。
type AuditService struct {
	repo   *repositories.AuditRepo
	logMu  sync.Mutex // 序列化审计写入（修复 P2：并发写致 prev_hash 断裂误报）
}

// Log 记录一条操作日志。
// userID<=0（未登录/系统事件，如登录失败、登出）解析到专用系统审计账户：
// operation_logs.user_id 为 NOT NULL + 外键，直插 0 必然约束失败导致整条日志
// 静默丢失（曾致登录失败/锁定类安全事件查无审计）。系统账户 is_active=0
// 且口令哈希不可校验，无法用于登录。
// ip 固化为 127.0.0.1（修复 P3：单机口径下操作 IP 恒为本机，不信任前端传参——
// 传参可任意伪造削弱审计可信度）。
func (a *AuditService) Log(userID int64, opType, module, content, result, ip string) {
	ip = "127.0.0.1"
	if userID <= 0 {
		if sid, err := a.repo.EnsureSystemAuditUser(); err == nil {
			userID = sid
		}
	}
	// 序列化哈希链写入：并发写会让两条日志读到同一 prev_hash，
	// 导致 VerifyChain 误报"断裂"（审计证据不可用）。
	a.logMu.Lock()
	defer a.logMu.Unlock()
	// AUD-P3：审计写失败不再完全静默——落 stderr（主日志旁路），
	// 关键安全事件（认证类）的审计丢失至少可见。
	if err := a.repo.LogOperation(userID, opType, module, content, result, ip); err != nil {
		fmt.Fprintf(os.Stderr, "[审计写失败] %s/%s: %v\n", opType, module, err)
	}
}

// SetAnchorPath 设置审计链外置锚点文件路径（Bootstrap 注入）。
func (a *AuditService) SetAnchorPath(p string) { a.repo.SetAnchorPath(p) }

// SetHMACKey 注入审计链 HMAC 密钥（AUD-P2-18；nil = 无键 sha256 兼容模式）。
func (a *AuditService) SetHMACKey(k []byte) { a.repo.SetHMACKey(k) }

// Query 分页查询日志。
func (a *AuditService) Query(q repositories.QueryLogQuery) ([]*models.OperationLog, int, error) {
	return a.repo.QueryLogs(q)
}

// VerifyChain 操作日志哈希链全链校验（O15 对齐）。
func (a *AuditService) VerifyChain() (*repositories.AuditChainVerifyResult, error) {
	return a.repo.VerifyChain()
}

// ---------------------------------------------------------------------------
// 认证服务
// ---------------------------------------------------------------------------

// AuthService 登录 / 改密。
type AuthService struct {
	repo  *repositories.UserRepo
	audit *AuditService
}

// EnsureBootstrap 创建默认管理员（幂等）。
func (a *AuthService) EnsureBootstrap() error { return a.repo.EnsureDefaultAdmin() }

// GetUserByID 按 ID 查询用户（改密后刷新会话用）。
func (a *AuthService) GetUserByID(id int64) (*models.User, error) { return a.repo.GetByID(id) }

// Login 登录（O11 对齐：连续 5 次失败锁 5 分钟；成功返回用户并清零失败计数）。
func (a *AuthService) Login(username, password, ip string) (*models.User, error) {
	if locked, lockMsg := a.repo.IsLoginLocked(username); locked {
		a.audit.Log(0, "登录", "认证", "用户 "+username+" 尝试登录", "失败："+lockMsg, ip)
		return nil, fmt.Errorf("%s", lockMsg)
	}
	u, err := a.repo.Authenticate(username, password)
	if err != nil {
		_ = a.repo.RecordLoginFailure(username)
		a.audit.Log(0, "登录", "认证", "用户 "+username+" 尝试登录", "失败：账号或口令错误", ip)
		// AUD-P3：对外统一口径（不存在/禁用/口令错误不可区分，防枚举）；
		// 内部差异仅保留在审计 detail 中。
		return nil, errors.New("用户名或密码错误")
	}
	_ = a.repo.ClearLoginFailures(username)
	_ = a.repo.TouchLastLogin(u.ID)
	a.audit.Log(u.ID, "登录", "认证", "用户 "+username+" 登录系统", "成功", ip)
	return u, nil
}

// ValidatePasswordComplexity 口令复杂度：≥8 位且含大小写字母、数字、特殊字符。
func ValidatePasswordComplexity(pw string) error {
	// AUD 决策⑨：bcrypt 硬限制 72 字节，超长口令直接拒绝（含中文等宽字符按字节计）。
	if len(pw) > 72 {
		return fmt.Errorf("口令过长（不超过 72 字节）")
	}
	if len([]rune(pw)) < 8 {
		return fmt.Errorf("口令长度不足 8 位")
	}
	var hasUpper, hasLower, hasDigit, hasSpecial bool
	for _, r := range pw {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			hasSpecial = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit || !hasSpecial {
		return fmt.Errorf("口令须包含大写字母、小写字母、数字与特殊字符")
	}
	return nil
}

// ChangePassword 自助修改密码（校验旧口令 + 复杂度策略），写审计；
// 成功后自动清零强制改密标志（仓储层处理）。
func (a *AuthService) ChangePassword(userID int64, oldPassword, newPassword, ip string) error {
	if err := ValidatePasswordComplexity(newPassword); err != nil {
		a.audit.Log(userID, "修改密码", "认证", "口令修改被拒绝", "失败："+err.Error(), ip)
		return err
	}
	if err := a.repo.UpdatePassword(userID, oldPassword, newPassword); err != nil {
		a.audit.Log(userID, "修改密码", "认证", "口令修改失败", "失败："+err.Error(), ip)
		return err
	}
	a.audit.Log(userID, "修改密码", "认证", "口令修改成功", "成功", ip)
	return nil
}

// ErrMustChangePassword 强制改密拦截错误（绑定层据此要求先改密）。
var ErrMustChangePassword = errors.New(
	"当前账户使用初始口令，必须先修改密码后才能继续（左侧用户区 → 修改密码）")

// EnforceMustChangePassword 强制改密门禁：must_change_password=1 的账户
// 仅放行改密操作（审计修复 #4——文档声明的强制改密落地）。
func (a *AuthService) EnforceMustChangePassword(u *models.User) error {
	if u != nil && u.MustChangePassword {
		return ErrMustChangePassword
	}
	return nil
}
