package repositories

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"dsra-go/models"
)

// AuditRepo 操作日志仓储（operation_logs 表）。
type AuditRepo struct {
	db         *sql.DB
	anchorPath string // 外置链锚点文件（可选；Bootstrap 注入 data/audit_anchor）
	hmacKey    []byte // AUD-P2-18：审计链 HMAC 密钥（可选；Bootstrap 注入，nil = 无键 sha256 模式）
}

// NewAuditRepo 构造。
func NewAuditRepo(db *sql.DB) *AuditRepo { return &AuditRepo{db: db} }

// SetAnchorPath 设置外置链锚点文件路径（修复 P2：链哈希无密钥无外部锚点，
// 能写库的攻击者可整链重算伪造校验通过；最新 self_hash 落库外文件后，
// 整链重写将与锚点不符而被检出）。空路径 = 不启用（既有测试兼容）。
func (r *AuditRepo) SetAnchorPath(p string) { r.anchorPath = p }

// SetHMACKey 注入审计链 HMAC 密钥（AUD-P2-18；nil = 无键 sha256 兼容模式）。
func (r *AuditRepo) SetHMACKey(k []byte) { r.hmacKey = k }

// EnsureSystemAuditUser 返回系统审计账户 id（幂等创建）。用于 user_id<=0 的
// 系统事件落库：账户 is_active=0 且口令哈希不可校验，仅供外键引用，无法登录。
func (r *AuditRepo) EnsureSystemAuditUser() (int64, error) {
	var id int64
	err := r.db.QueryRow("SELECT id FROM users WHERE username = '__system__'").Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	res, err := r.db.Exec(`INSERT INTO users (username, password_hash, role, is_active)
		VALUES ('__system__', 'x', 'admin', 0)`)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// LogOperation 记录操作日志（O15 对齐 Python log_operation：哈希链防篡改）。
//
// 每条日志 prev_hash = 上一条 self_hash；
// self_hash = sha256(prev_hash + pythonJSON(payload))，
// payload 键序/分隔符与 Python json.dumps(sort_keys=True, ensure_ascii=False) 字节一致，
// 保证 Go 追加的日志可与旧 Python 库的链无缝续接并全链重算校验。
func (r *AuditRepo) LogOperation(userID int64, opType, module, content, result, ip string) error {
	// AUD-P2-23：BEGIN IMMEDIATE 在事务开始即取写锁——prev_hash 读取在写锁内完成，
	// 跨进程（--multi 双实例）并发写不再读到同一 prev 而链分叉；busy_timeout 兜底等待。
	// （独占连接：事务语句必须同连接执行）
	ctx := context.Background()
	conn, err := r.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("insert operation log: conn: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("insert operation log: begin immediate: %w", err)
	}
	rollback := func(reason string, cause error) error {
		_, _ = conn.ExecContext(ctx, "ROLLBACK")
		return fmt.Errorf("%s: %w", reason, cause)
	}
	var prevHash string
	if err := conn.QueryRowContext(ctx,
		"SELECT COALESCE(self_hash, '') FROM operation_logs ORDER BY id DESC LIMIT 1",
	).Scan(&prevHash); err != nil && err != sql.ErrNoRows {
		return rollback("insert operation log: read prev hash", err)
	}
	createdAt := time.Now().Format("2006-01-02 15:04:05")
	payload := pythonStyleJSON(map[string]any{
		"user_id":           userID,
		"operation_type":    opType,
		"operation_module":  module,
		"operation_content": content,
		"operation_result":  result,
		"ip_address":        ip,
		"created_at":        createdAt,
	})
	// AUD-P2-18：注入 HMAC 密钥时链哈希升级为 HMAC-SHA256，并逐条落 hash_algo 标记；
	// 未注入（旧库/密钥不可用）兼容无键 sha256 口径。
	algo := "sha256"
	if r.hmacKey != nil {
		algo = "hmac"
	}
	selfHash := chainHash(r.hmacKey, prevHash, payload)
	if _, err := conn.ExecContext(ctx, `INSERT INTO operation_logs
		(user_id, operation_type, operation_module, operation_content, operation_result,
		 ip_address, created_at, prev_hash, self_hash, hash_algo)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, opType, module, content, result, ip, createdAt, prevHash, selfHash, algo); err != nil {
		return rollback("insert operation log", err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return rollback("insert operation log: commit", err)
	}
	// 外置锚点同步（best-effort，失败不影响日志写入）；
	// AUD-P2：写失败时落 .stale 标记——VerifyChain 据此区分“锚点陈旧（写失败）”
	// 与“整链被重写伪造”，避免可用性故障呈现为完整性告警。
	if r.anchorPath != "" {
		if merr := os.MkdirAll(filepath.Dir(r.anchorPath), 0o700); merr == nil {
			if werr := os.WriteFile(r.anchorPath, []byte(selfHash), 0o600); werr != nil {
				_ = os.WriteFile(r.anchorPath+".stale", []byte(time.Now().Format(time.RFC3339)), 0o600)
			} else {
				_ = os.Remove(r.anchorPath + ".stale")
			}
		}
	}
	return nil
}

// chainHash 计算链哈希（AUD-P2-18）：注入 HMAC 密钥时为 HMAC-SHA256，
// 否则兼容旧无键 sha256 口径。
func chainHash(key []byte, prevHash, payload string) string {
	if key != nil {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(prevHash + payload))
		return hex.EncodeToString(mac.Sum(nil))
	}
	sum := sha256.Sum256([]byte(prevHash + payload))
	return fmt.Sprintf("%x", sum)
}

// pythonStyleJSON 复刻 Python json.dumps(sort_keys=True, ensure_ascii=False) 的
// 默认分隔符形态（键排序、", " 项间、": " 键值间、非 ASCII 不转义、HTML 不转义）。
func pythonStyleJSON(m map[string]any) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(", ")
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteString(": ")
		v := m[k]
		var vb []byte
		if iv, ok := v.(int64); ok {
			vb = []byte(strconv.FormatInt(iv, 10))
		} else if iv, ok := v.(int); ok {
			vb = []byte(strconv.Itoa(iv))
		} else {
			enc := json.NewEncoder(bytes.NewBufferString(""))
			_ = enc
			var buf bytes.Buffer
			enc2 := json.NewEncoder(&buf)
			enc2.SetEscapeHTML(false)
			_ = enc2.Encode(v)
			vb = bytes.TrimRight(buf.Bytes(), "\n")
		}
		b.Write(vb)
	}
	b.WriteString("}")
	return b.String()
}

// AuditChainVerifyResult 哈希链全链校验结果（对齐 Python verify_operation_log_chain）。
type AuditChainVerifyResult struct {
	OK       bool     `json:"ok"`
	Total    int      `json:"total"`
	BrokenAt int64    `json:"broken_at,omitempty"` // 首个断裂条目 ID
	Errors   []string `json:"errors,omitempty"`
}

// VerifyChain 全链完整性校验：从首条重算 prev_hash/self_hash。
func (r *AuditRepo) VerifyChain() (*AuditChainVerifyResult, error) {
	rows, err := r.db.Query(`SELECT id, COALESCE(user_id,0), COALESCE(operation_type,''),
		COALESCE(operation_module,''), COALESCE(operation_content,''),
		COALESCE(operation_result,''), COALESCE(ip_address,''),
		COALESCE(created_at,''), COALESCE(prev_hash,''), COALESCE(self_hash,''),
		COALESCE(hash_algo,'sha256')
		FROM operation_logs ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := &AuditChainVerifyResult{OK: true, Errors: []string{}}
	prev := ""
	last := ""
	first := true
	for rows.Next() {
		var id, userID int64
		var opType, module, content, result, ip, createdAt, prevHash, selfHash, hashAlgo string
		if err := rows.Scan(&id, &userID, &opType, &module, &content, &result, &ip,
			&createdAt, &prevHash, &selfHash, &hashAlgo); err != nil {
			return nil, err
		}
		res.Total++
		if first {
			first = false
		} else if prevHash != prev {
			res.OK = false
			if res.BrokenAt == 0 {
				res.BrokenAt = id
			}
			res.Errors = append(res.Errors, fmt.Sprintf("条目 %d prev_hash 断裂", id))
		}
		payload := pythonStyleJSON(map[string]any{
			"user_id":           userID,
			"operation_type":    opType,
			"operation_module":  module,
			"operation_content": content,
			"operation_result":  result,
			"ip_address":        ip,
			"created_at":        createdAt,
		})
		// AUD-P2-18：按逐条 hash_algo 校验（hmac=密钥哈希；sha256=无键兼容存量），
		// hmac 条目绝不接受无键哈希冒充。
		var algoKey []byte
		if hashAlgo == "hmac" {
			algoKey = r.hmacKey
		}
		expect := chainHash(algoKey, prevHash, payload)
		if expect != selfHash {
			res.OK = false
			if res.BrokenAt == 0 {
				res.BrokenAt = id
			}
			msg := fmt.Sprintf("条目 %d self_hash 不匹配（内容被改动）", id)
			if hashAlgo == "hmac" && r.hmacKey == nil {
				msg += "：该条目为 HMAC 模式但当前未注入校验密钥"
			}
			res.Errors = append(res.Errors, msg)
		}
		prev = selfHash
		last = selfHash
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 外置锚点比对：库内最新 self_hash 与库外锚点文件不符 → 整链可能被重写伪造；
	// AUD-P2：锚点旁存在 .stale 标记时降级为“锚点陈旧”提示（写失败≠链被重写）。
	if r.anchorPath != "" {
		stale := false
		if _, serr := os.Stat(r.anchorPath + ".stale"); serr == nil {
			stale = true
		}
		if ab, aerr := os.ReadFile(r.anchorPath); aerr == nil {
			anchor := strings.TrimSpace(string(ab))
			if anchor != "" && anchor != last {
				if stale {
					res.Errors = append(res.Errors, "外置锚点陈旧（锚点同步曾失败），与库内最新哈希不一致——非整链重写证据")
				} else {
					res.OK = false
					res.Errors = append(res.Errors, "外置锚点与库内最新哈希不一致（可能整链被重写伪造）")
				}
			}
		}
	}
	return res, nil
}

// QueryLogQuery 日志查询条件。
type QueryLogQuery struct {
	UserID   int64  // 0 = 全部
	OpType   string // 空 = 全部
	Keyword  string // 内容模糊匹配
	Page     int
	PageSize int
}

// QueryLogs 条件分页查询（返回条目 + 总数）。
// auditWhere 组装 QueryLogQuery 过滤条件（QueryLogs/QueryLogsAll 共用）。
func auditWhere(q QueryLogQuery) (string, []any) {
	where := []string{"1=1"}
	var args []any
	if q.UserID > 0 {
		where = append(where, "user_id = ?")
		args = append(args, q.UserID)
	}
	if q.OpType != "" {
		where = append(where, "operation_type = ?")
		args = append(args, q.OpType)
	}
	if q.Keyword != "" {
		// AUD-P3：转义 %/_ 通配符（用户可注入通配符放大全表匹配成本）。
		kw := strings.NewReplacer("%", "\\%", "_", "\\_").Replace(q.Keyword)
		where = append(where, "operation_content LIKE ? ESCAPE '\\'")
		args = append(args, "%"+kw+"%")
	}
	return strings.Join(where, " AND "), args
}

// QueryLogsAll 全量导出查询（同一过滤条件，不分页；修复：导出曾复用分页查询，
// PageSize 钳制 ≤500 导致导出静默截断为单页）。
func (r *AuditRepo) QueryLogsAll(q QueryLogQuery) ([]*models.OperationLog, error) {
	whereSQL, args := auditWhere(q)
	rows, err := r.db.Query(`SELECT id, user_id, operation_type, operation_module,
		operation_content, operation_result, ip_address, COALESCE(prev_hash,''), COALESCE(self_hash,''), created_at
		FROM operation_logs WHERE `+whereSQL+" ORDER BY id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.OperationLog{}
	for rows.Next() {
		l := &models.OperationLog{}
		var ip, content, result, prevHash, selfHash sql.NullString
		if err := rows.Scan(&l.ID, &l.UserID, &l.OperationType, &l.OperationModule,
			&content, &result, &ip, &prevHash, &selfHash, &l.CreatedAt); err != nil {
			return nil, err
		}
		l.OperationContent, l.OperationResult, l.IPAddress = content.String, result.String, ip.String
		l.PrevHash, l.SelfHash = prevHash.String, selfHash.String
		out = append(out, l)
	}
	return out, rows.Err()
}

func (r *AuditRepo) QueryLogs(q QueryLogQuery) ([]*models.OperationLog, int, error) {
	whereSQL, args := auditWhere(q)

	var total int
	if err := r.db.QueryRow(
		"SELECT COUNT(*) FROM operation_logs WHERE "+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	page, size := q.Page, q.PageSize
	if page < 1 {
		page = 1
	}
	if size < 1 || size > 500 {
		size = 50
	}
	args = append(args, size, (page-1)*size)
	rows, err := r.db.Query(`SELECT id, user_id, operation_type, operation_module,
		operation_content, operation_result, ip_address, COALESCE(prev_hash,''), COALESCE(self_hash,''), created_at
		FROM operation_logs WHERE `+whereSQL+" ORDER BY id DESC LIMIT ? OFFSET ?", args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*models.OperationLog{}
	for rows.Next() {
		l := &models.OperationLog{}
		var ip, content, result, prevHash, selfHash sql.NullString
		if err := rows.Scan(&l.ID, &l.UserID, &l.OperationType, &l.OperationModule,
			&content, &result, &ip, &prevHash, &selfHash, &l.CreatedAt); err != nil {
			return nil, 0, err
		}
		l.OperationContent, l.OperationResult, l.IPAddress = content.String, result.String, ip.String
		l.PrevHash, l.SelfHash = prevHash.String, selfHash.String
		out = append(out, l)
	}
	return out, total, rows.Err()
}

// TechCheckRepo 技术核查结果仓储（tech_check_results 表；判定仅为草稿，须人工复核）。
type TechCheckRepo struct{ db *sql.DB }

// NewTechCheckRepo 构造。
func NewTechCheckRepo(db *sql.DB) *TechCheckRepo { return &TechCheckRepo{db: db} }

// SaveTechCheckResult 保存核查结果（对齐 Python save_tech_check_result）。
func (r *TechCheckRepo) SaveTechCheckResult(projectID int64, checkType, sourceType, fileName,
	fileHash, ruleSetNames, ruleSetVersion, summary, itemVerdicts, findingsJSON, fileError string,
	createdBy int64) (int64, error) {
	res, err := r.db.Exec(`INSERT INTO tech_check_results
		(project_id, check_type, source_type, file_name, file_hash, rule_set_names,
		 rule_set_version, summary, item_verdicts, findings, file_error, review_status, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_review', ?)`,
		projectID, checkType, sourceType, fileName, fileHash, ruleSetNames,
		ruleSetVersion, summary, itemVerdicts, findingsJSON, fileError, createdBy)
	if err != nil {
		return 0, fmt.Errorf("insert tech check result: %w", err)
	}
	return res.LastInsertId()
}

// TechCheckRecord 技术核查结果记录。
type TechCheckRecord struct {
	Result models.TechCheckResult
}

// UpdateFindings 更新核查结果 findings JSON（现场核查清单回写；不改复核状态）。
func (r *TechCheckRepo) UpdateFindings(id int64, findingsJSON string) error {
	_, err := r.db.Exec(`UPDATE tech_check_results SET findings=? WHERE id=?`, findingsJSON, id)
	if err != nil {
		return fmt.Errorf("update findings: %w", err)
	}
	return nil
}

// GetTechCheckResult 按 ID 查询原始行（JSON 字段以字符串返回，由服务层反序列化）。
func (r *TechCheckRepo) GetTechCheckResult(id int64) (models.TechCheckResult, error) {
	return r.scanOne("SELECT "+techCheckCols+" FROM tech_check_results WHERE id = ?", id)
}

// ListTechCheckResults 项目核查结果列表。
func (r *TechCheckRepo) ListTechCheckResults(projectID int64) ([]models.TechCheckResult, error) {
	rows, err := r.db.Query(
		"SELECT "+techCheckCols+" FROM tech_check_results WHERE project_id = ? ORDER BY id DESC",
		projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.TechCheckResult{}
	for rows.Next() {
		res, err := scanTechCheckRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, rows.Err()
}

const techCheckCols = `id, project_id, check_type, source_type, file_name, file_hash,
	rule_set_names, rule_set_version, summary, item_verdicts, findings, file_error, review_status,
	reviewed_by, reviewed_at, created_by, created_at`

func scanTechCheckRow(row interface{ Scan(...any) error }) (models.TechCheckResult, error) {
	r := models.TechCheckResult{}
	var reviewedBy, createdBy sql.NullInt64
	var reviewedAt sql.NullTime
	err := row.Scan(&r.ID, &r.ProjectID, &r.CheckType, &r.SourceType, &r.FileName, &r.FileHash,
		&r.RuleSetNames, &r.RuleSetVersion, &r.Summary, &r.ItemVerdicts, &r.Findings, &r.FileError,
		&r.ReviewStatus, &reviewedBy, &reviewedAt, &createdBy, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, errors.New("tech check result not found")
	}
	if err != nil {
		return r, err
	}
	if reviewedBy.Valid {
		r.ReviewedBy = reviewedBy.Int64
	}
	if reviewedAt.Valid {
		r.ReviewedAt = &reviewedAt.Time
	}
	if createdBy.Valid {
		r.CreatedBy = createdBy.Int64
	}
	return r, nil
}

func (r *TechCheckRepo) scanOne(q string, args ...any) (models.TechCheckResult, error) {
	return scanTechCheckRow(r.db.QueryRow(q, args...))
}

// UpdateReviewStatus 人工复核（confirmed / rejected），对齐 update_tech_check_review。
func (r *TechCheckRepo) UpdateReviewStatus(id int64, status string, reviewedBy int64) error {
	if status != "confirmed" && status != "rejected" && status != "pending_review" {
		return errors.New("非法复核状态: " + strconv.Quote(status))
	}
	_, err := r.db.Exec(`UPDATE tech_check_results
		SET review_status = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP WHERE id = ?`,
		status, reviewedBy, id)
	return err
}

// DeleteTechCheckResult 删除核查结果（可限定项目归属）。
func (r *TechCheckRepo) DeleteTechCheckResult(id, projectID int64) error {
	if projectID > 0 {
		_, err := r.db.Exec(
			"DELETE FROM tech_check_results WHERE id = ? AND project_id = ?", id, projectID)
		return err
	}
	_, err := r.db.Exec("DELETE FROM tech_check_results WHERE id = ?", id)
	return err
}

// EvidenceRepo 佐证材料仓储（evidence_materials 表；文件本体由服务层加密落盘）。
type EvidenceRepo struct{ db *sql.DB }

// NewEvidenceRepo 构造。
func NewEvidenceRepo(db *sql.DB) *EvidenceRepo { return &EvidenceRepo{db: db} }

// SaveEvidenceMaterial 登记证据材料（文件已由服务层加密写入；
// uploaded_by=0 归一化为 NULL，避免指向不存在的外键）。
func (r *EvidenceRepo) SaveEvidenceMaterial(m *models.EvidenceMaterial) (int64, error) {
	var uploadedBy any
	if m.UploadedBy > 0 {
		uploadedBy = m.UploadedBy
	}
	res, err := r.db.Exec(`INSERT INTO evidence_materials
		(project_id, result_id, file_name, file_path, file_size, file_type, uploaded_by, file_sha256)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ProjectID, m.ResultID, m.FileName, m.FilePath, m.FileSize, m.FileType, uploadedBy, m.FileSHA256)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListEvidenceMaterials 按访谈结果列出材料。
func (r *EvidenceRepo) ListEvidenceMaterials(resultID int64) ([]*models.EvidenceMaterial, error) {
	rows, err := r.db.Query(`SELECT id, project_id, result_id, file_name, file_path,
		file_size, file_type, upload_time, uploaded_by, COALESCE(file_sha256,'')
		FROM evidence_materials WHERE result_id = ? ORDER BY id`, resultID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.EvidenceMaterial{}
	for rows.Next() {
		m := &models.EvidenceMaterial{}
		var fsize sql.NullInt64
		var ftype sql.NullString
		var uploadedBy sql.NullInt64
		var fsha sql.NullString
		if err := rows.Scan(&m.ID, &m.ProjectID, &m.ResultID, &m.FileName, &m.FilePath,
			&fsize, &ftype, &m.UploadTime, &uploadedBy, &fsha); err != nil {
			return nil, err
		}
		m.FileSHA256 = fsha.String
		if fsize.Valid {
			m.FileSize = fsize.Int64
		}
		m.FileType = ftype.String
		if uploadedBy.Valid {
			m.UploadedBy = uploadedBy.Int64
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
