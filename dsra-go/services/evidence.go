package services

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"dsra-go/crypto"
	"dsra-go/engines/layera"
	"dsra-go/models"
	"dsra-go/repositories"
)

// EvidenceService 佐证材料服务：文件本体 AES-256 加密落盘（DSRA-ENC1），
// 原始敏感数据永不落库（继承 Python 版 A5 约束）。
// 加密密钥：首次使用时随机生成并落盘 data/evidence/.evidence_key（0600），
// 历史文件（默认口令派生/明文）自动兼容读取（审计修复 #1）。
type EvidenceService struct {
	repo   *repositories.EvidenceRepo
	audit  *AuditService
	dbPath string     // 证据目录根（如 data）；空则默认 "data"
	keyMu  sync.Mutex // 保护 key 懒加载（修复 P2：并发首用数据竞争）
	key    []byte     // 随机数据密钥（Bootstrap 注入；nil 时懒加载）
}

func (s *EvidenceService) evidenceDir() string {
	root := s.dbPath
	if root == "" {
		root = "data"
	}
	return filepath.Join(root, "evidence")
}

// dataKey 当前随机数据密钥（懒加载）。
// AUD-P1-06：密钥不可用时 fail-closed——拒绝加密/解密操作并写审计，
// 不得静默降级到公开硬编码默认密钥（架空加密承诺）。
func (s *EvidenceService) dataKey() ([]byte, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.key != nil {
		return s.key, nil
	}
	dir := s.evidenceDir()
	k, err := crypto.LoadOrCreateDataKey(filepath.Join(dir, ".evidence_key"))
	if err != nil {
		if s.audit != nil {
			s.audit.Log(0, "证据加密", "证据材料",
				"数据密钥不可用，已拒绝加密操作（请从备份恢复 .evidence_key）: "+err.Error(), "失败", "")
		}
		return nil, fmt.Errorf("证据数据密钥不可用（请从备份恢复 data/evidence/.evidence_key）：%w", err)
	}
	s.key = k
	return k, nil
}

// AddEvidence 将源文件加密后登记为访谈结果佐证材料（写审计）。
func (s *EvidenceService) AddEvidence(userID int64, projectID, resultID int64,
	srcPath, ip string) (*models.EvidenceMaterial, error) {
	if err := errIfFileTooLarge(srcPath, MaxEvidenceBytes, "证据材料"); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return nil, fmt.Errorf("读取源文件失败: %w", err)
	}
	dir := s.evidenceDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	// 落盘文件名：项目+结果ID+纳秒时间戳+原始文件名（AUD-P2-07：秒级时间戳
	// 同秒同名会互相覆盖，改纳秒精度并携带 resultID 隔离）
	base := filepath.Base(srcPath)
	dst := filepath.Join(dir, fmt.Sprintf("ev%d_%d_%d_%s", projectID, resultID, timeNowUnixNano(), sanitizeName(base)))
	k, err := s.dataKey()
	if err != nil {
		return nil, err
	}
	if err := crypto.WriteEncryptedFile(dst, raw, k); err != nil {
		return nil, fmt.Errorf("证据加密落盘失败: %w", err)
	}
	// 修复 P2：记录密文 SHA-256（0013），读取时校验——无认证 AES-CBC 下
	// 落盘文件被篡改不再无留痕。
	sum, herr := fileSHA256(dst)
	if herr != nil {
		return nil, fmt.Errorf("计算证据完整性哈希失败: %w", herr)
	}
	m := &models.EvidenceMaterial{
		ProjectID: projectID, ResultID: resultID,
		FileName: base, FilePath: dst,
		FileSize: int64(len(raw)), FileType: strings.ToLower(filepath.Ext(base)),
		UploadedBy: userID, FileSHA256: sum,
	}
	id, err := s.repo.SaveEvidenceMaterial(m)
	if err != nil {
		_ = os.Remove(dst)
		return nil, err
	}
	m.ID = id
	s.audit.Log(userID, "上传", "证据材料",
		fmt.Sprintf("项目 %d 访谈结果 %d 添加佐证「%s」（%d 字节，AES-256 加密）",
			projectID, resultID, base, len(raw)), "成功", ip)
	return m, nil
}

// ListByResult 按访谈结果列出材料。
func (s *EvidenceService) ListByResult(resultID int64) ([]*models.EvidenceMaterial, error) {
	return s.repo.ListEvidenceMaterials(resultID)
}

// ReadDecrypted 读取证据文件明文（历史明文文件原样返回；历史默认口令加密文件自动兼容）。
// 修复 P2：登记过 SHA-256 的材料先校验密文完整性，被篡改/损坏时拒绝读取。
func (s *EvidenceService) ReadDecrypted(m *models.EvidenceMaterial) ([]byte, error) {
	if m.FileSHA256 != "" {
		sum, err := fileSHA256(m.FilePath)
		if err != nil {
			return nil, fmt.Errorf("证据文件不可读: %w", err)
		}
		if sum != strings.ToLower(m.FileSHA256) {
			return nil, fmt.Errorf("证据文件完整性校验失败（可能被篡改或损坏）：%s", m.FileName)
		}
	}
	k, err := s.dataKey()
	if err != nil {
		return nil, err
	}
	return crypto.ReadEncryptedFileCompat(m.FilePath, k)
}

// fileSHA256 计算文件 SHA-256（十六进制小写）。
func fileSHA256(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum), nil
}

func sanitizeName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-', r >= 0x4E00 && r <= 0x9FFF:
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		b.WriteString("file")
	}
	return b.String()
}

// TechCheckService 技术核查服务：调用层次 A 引擎 → 结果入库（草稿）→ 人工复核。
type TechCheckService struct {
	repo     *repositories.TechCheckRepo
	projects *repositories.ProjectRepo
	audit    *AuditService
}

// RunFile 对取证文件执行核查并入库（review_status=pending_review；写审计）。
func (s *TechCheckService) RunFile(userID, projectID int64, filePath, ip string) (*models.TechCheckResult, error) {
	res := layera.RunCheckFile(filePath, rulesDirFor())
	checkType := res.CheckType
	ruleSetNames, _ := json.Marshal(res.RuleSetNames)
	summary, _ := json.Marshal(res.Summarize())
	itemVerdicts, _ := json.Marshal(res.ItemVerdicts)
	findings, _ := json.Marshal(res.Findings)

	id, err := s.repo.SaveTechCheckResult(projectID, checkType, "file_import",
		res.FileName, res.FileHash, string(ruleSetNames), res.RuleSetVersion,
		string(summary), string(itemVerdicts), string(findings), res.FileError, userID)
	if err != nil {
		s.audit.Log(userID, "导入", "技术核查",
			fmt.Sprintf("项目 %d 文件「%s」核查入库失败", projectID, res.FileName), "失败："+err.Error(), ip)
		return nil, err
	}
	saved, err := s.repo.GetTechCheckResult(id)
	if err != nil {
		return nil, err
	}
	s.audit.Log(userID, "导入", "技术核查",
		fmt.Sprintf("项目 %d 文件「%s」核查完成（%d 项判定，待人工复核）",
			projectID, res.FileName, len(res.Findings)), "成功", ip)
	return &saved, nil
}

// List 项目核查结果列表。
func (s *TechCheckService) List(projectID int64) ([]models.TechCheckResult, error) {
	return s.repo.ListTechCheckResults(projectID)
}

// Get 单条结果。
func (s *TechCheckService) Get(id int64) (models.TechCheckResult, error) {
	return s.repo.GetTechCheckResult(id)
}

// Review 人工复核（confirmed 后方可作为评估依据；写审计）。
func (s *TechCheckService) Review(userID int64, id int64, status, ip string) error {
	if status != "confirmed" && status != "rejected" {
		return fmt.Errorf("复核状态仅允许 confirmed/rejected")
	}
	rec, err := s.repo.GetTechCheckResult(id)
	if err != nil {
		return err
	}
	if err := s.repo.UpdateReviewStatus(id, status, userID); err != nil {
		return err
	}
	s.audit.Log(userID, "复核", "技术核查",
		fmt.Sprintf("核查结果 %d（%s）人工复核 → %s", id, rec.FileName, status), "成功", ip)
	return nil
}

// Delete 删除核查结果（写审计）。
func (s *TechCheckService) Delete(userID int64, id, projectID int64, ip string) error {
	if err := s.repo.DeleteTechCheckResult(id, projectID); err != nil {
		return err
	}
	s.audit.Log(userID, "删除", "技术核查",
		fmt.Sprintf("核查结果 %d 删除（项目 %d）", id, projectID), "成功", ip)
	return nil
}

func timeNowUnix() int64 { return time.Now().Unix() }

// timeNowUnixNano 纳秒精度（AUD-P2-07：同秒同名证据防覆盖）。
func timeNowUnixNano() int64 { return time.Now().UnixNano() }

// rulesDirFor 规则目录解析（与 layera.rulesDirEnv 同语义）。
func rulesDirFor() string {
	if v := os.Getenv("DSRA_RULES_DIR"); v != "" {
		return v
	}
	return "rules"
}
