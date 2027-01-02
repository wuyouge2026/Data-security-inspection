package services

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"dsra-go/repositories"
	"dsra-go/riskengine"
)

// SystemService 系统管理服务（P5）：备份/恢复、审计导出、阈值配置、临时清理、旧库导入。
type SystemService struct {
	repo       *repositories.SystemRepo
	audit      *AuditService
	interviews *repositories.InterviewRepo
	dbPath     string // 数据库文件路径（Bootstrap 注入；恢复编排由 App 层执行）
	backupMu   sync.Mutex // AUD-P2-14：备份/恢复互斥（CheckpointWAL 与 ReadFile 交错会撕裂副本）
}

// SetDBPath 注入数据库文件路径（备份/恢复/清理目录推导依据）。
func (s *SystemService) SetDBPath(p string) {
	if s.dbPath == "" && p != "" {
		s.dbPath = p
	}
}

// BackupDatabase 备份数据库（WAL 检查点 + 文件复制；写审计）。
func (s *SystemService) BackupDatabase(userID int64, backupPath, ip string) error {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	if err := s.repo.CheckpointWAL(); err != nil {
		return err
	}
	raw, err := os.ReadFile(s.dbPath)
	if err != nil {
		s.audit.Log(userID, "备份", "系统管理",
			fmt.Sprintf("数据库备份失败：%v", err), "失败", ip)
		return err
	}
	if err := os.WriteFile(backupPath, raw, 0o600); err != nil {
		s.audit.Log(userID, "备份", "系统管理",
			fmt.Sprintf("数据库备份写入失败（%s）：%v", backupPath, err), "失败", ip)
		return err
	}
	s.audit.Log(userID, "备份", "系统管理",
		fmt.Sprintf("数据库备份至 %s（%d 字节）", backupPath, len(raw)), "成功", ip)
	return nil
}

// ValidateBackup 校验备份/旧库文件（只读，不改动）。
func (s *SystemService) ValidateBackup(path string) (*repositories.SQLiteValidationResult, error) {
	return s.repo.ValidateSQLiteFile(path)
}

// AutoBackupCurrent 恢复前自动备份当前库（对齐 Python restore_database 语义）。
func (s *SystemService) AutoBackupCurrent() (string, error) {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	// 修复 P3：时间戳精确到毫秒，同一秒内两次恢复不再互相覆盖自动备份
	ts := time.Now().Format("20060102_150405.000")
	backup := fmt.Sprintf("%s.backup.%s", s.dbPath, ts)
	if err := s.repo.CheckpointWAL(); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(s.dbPath)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(backup, raw, 0o600); err != nil {
		return "", err
	}
	return backup, nil
}

// ReplaceCurrentDB 用备份文件替换当前数据库文件（调用方须已关闭数据库连接）。
// 修复 P2：改用“写临时文件 → os.Rename 原子替换”，原先截断覆写在恢复中断
// （断电/进程被杀/磁盘满）时会使主库处于半写状态、应用不可启动。
// 清理 WAL/SHM 残留，避免旧日志干扰新库。
func (s *SystemService) ReplaceCurrentDB(backupPath string) error {
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		return err
	}
	tmp := s.dbPath + ".restore-tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.dbPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Remove(s.dbPath + "-wal")
	_ = os.Remove(s.dbPath + "-shm")
	return nil
}

// ExportAuditCSV 审计日志 CSV 导出（UTF-8 BOM + 中文表头，Excel 友好；写审计）。
// 修复 P2：改用不分页的 QueryLogsAll——原先复用分页查询（PageSize 钳制 ≤500），
// 导出静默截断为单页。
func (s *SystemService) ExportAuditCSV(userID int64, q repositories.QueryLogQuery, csvPath, ip string) error {
	logs, err := s.audit.repo.QueryLogsAll(q)
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("\uFEFF") // BOM
	b.WriteString("ID,用户ID,操作类型,操作模块,操作内容,操作结果,IP地址,操作时间\n")
	for _, l := range logs {
		ts := ""
		if l.CreatedAt != nil {
			ts = l.CreatedAt.Format("2006-01-02 15:04:05")
		}
		row := []string{
			fmt.Sprintf("%d", l.ID), fmt.Sprintf("%d", l.UserID),
			csvCell(csvSanitize(l.OperationType)), csvCell(csvSanitize(l.OperationModule)),
			csvCell(csvSanitize(l.OperationContent)), csvCell(csvSanitize(l.OperationResult)),
			csvCell(csvSanitize(l.IPAddress)), ts,
		}
		b.WriteString(strings.Join(row, ",") + "\n")
	}
	if err := os.WriteFile(csvPath, []byte(b.String()), 0o600); err != nil {
		s.audit.Log(userID, "导出", "日志审计",
			fmt.Sprintf("审计日志 CSV 导出失败（%d 条）：%v", len(logs), err), "失败", ip)
		return err
	}
	s.audit.Log(userID, "导出", "日志审计",
		fmt.Sprintf("审计日志 CSV 导出（%d 条）至 %s", len(logs), csvPath), "成功", ip)
	return nil
}

func csvCell(s string) string {
	s = strings.ReplaceAll(s, "\"", "\"\"")
	if strings.ContainsAny(s, ",\n\r\"") {
		return "\"" + s + "\""
	}
	return s
}

// Thresholds 风险等级阈值（乘积法 1-25 分制）。
type Thresholds struct {
	High   int `json:"high"`
	Medium int `json:"medium"`
}

// GetThresholds 读取阈值（对齐 riskengine.load_thresholds：非法回退默认 + 防御）。
func (s *SystemService) GetThresholds() Thresholds {
	high, medium := riskengine.DefaultHighThreshold, riskengine.DefaultMediumThreshold
	if v, ok, _ := s.repo.GetConfig("high_risk_threshold"); ok {
		if n, valid := riskengine.ParseThreshold(v); valid {
			high = n
		}
	}
	if v, ok, _ := s.repo.GetConfig("medium_risk_threshold"); ok {
		if n, valid := riskengine.ParseThreshold(v); valid {
			medium = n
		}
	}
	high, medium = riskengine.LoadThresholdsDefense(high, medium)
	return Thresholds{High: high, Medium: medium}
}

// SetThresholds 保存阈值（校验 1-25 口径 + 防御；写审计）。
func (s *SystemService) SetThresholds(userID int64, high, medium int, ip string) error {
	// 复刻 Python 口径：越界/非法回退默认值，防御规则兜底
	if _, valid := riskengine.ParseThreshold(fmt.Sprintf("%d", high)); !valid {
		high = riskengine.DefaultHighThreshold
	}
	if _, valid := riskengine.ParseThreshold(fmt.Sprintf("%d", medium)); !valid {
		medium = riskengine.DefaultMediumThreshold
	}
	high, medium = riskengine.LoadThresholdsDefense(high, medium)
	if err := s.repo.SetConfig("high_risk_threshold", fmt.Sprintf("%d", high),
		"高风险阈值（乘积法 1-25）"); err != nil {
		return err
	}
	if err := s.repo.SetConfig("medium_risk_threshold", fmt.Sprintf("%d", medium),
		"中风险阈值（乘积法 1-25）"); err != nil {
		return err
	}
	s.audit.Log(userID, "修改", "系统配置",
		fmt.Sprintf("风险等级阈值调整：高≥%d，中≥%d", high, medium), "成功", ip)
	return nil
}

// GetLogRetentionDays 日志保留天数（默认 365）。
func (s *SystemService) GetLogRetentionDays() int {
	v, ok, _ := s.repo.GetConfig("log_retention_days")
	if !ok {
		return 365
	}
	n := 0
	fmt.Sscanf(v, "%d", &n)
	if n < 30 {
		n = 365
	}
	return n
}

// SetLogRetentionDays 设置日志保留天数（≥30 天，写审计）。
func (s *SystemService) SetLogRetentionDays(userID int64, days int, ip string) error {
	if days < 30 {
		return fmt.Errorf("日志保留天数不得少于 30 天")
	}
	if err := s.repo.SetConfig("log_retention_days", fmt.Sprintf("%d", days),
		"操作日志保留天数"); err != nil {
		return err
	}
	s.audit.Log(userID, "修改", "系统配置",
		fmt.Sprintf("日志保留天数调整为 %d 天", days), "成功", ip)
	return nil
}

// CleanupResult 孤立文件清理结果。
type CleanupResult struct {
	Removed     int      `json:"removed"`
	Kept        int      `json:"kept"`
	RemovedList []string `json:"removed_list,omitempty"`
}

// CleanupOrphanEvidence 清理证据目录孤立文件（超过 N 天且未在库中登记；
// 对齐 Python cleanup_temp_files 语义），写审计。
func (s *SystemService) CleanupOrphanEvidence(userID int64, daysOld int, ip string) (*CleanupResult, error) {
	// AUD-P3：daysOld≤0 时 cutoff 落在未来 → 全目录误删；显式拒绝。
	if daysOld < 1 {
		return nil, fmt.Errorf("daysOld 必须 ≥1（当前 %d）", daysOld)
	}
	evidenceDir := filepath.Join(filepath.Dir(s.dbPath), "evidence")
	entries, err := os.ReadDir(evidenceDir)
	if err != nil {
		if os.IsNotExist(err) {
			return &CleanupResult{}, nil
		}
		return nil, err
	}
	cutoff := time.Now().AddDate(0, 0, -daysOld)
	res := &CleanupResult{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		// 跳过点开头文件：.evidence_key 是全部证据（DSRA-ENC1）的唯一随机密钥，
		// 不登记进 evidence_materials 表，被当孤立文件删除会致历史证据永久不可解密。
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		fp := filepath.Join(evidenceDir, e.Name())
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		exists, err := s.repo.EvidencePathExists(fp)
		if err != nil || exists {
			res.Kept++
			continue
		}
		if err := os.Remove(fp); err == nil {
			res.Removed++
			res.RemovedList = append(res.RemovedList, e.Name())
		}
	}
	if res.Removed > 0 {
		s.audit.Log(userID, "清理", "系统管理",
			fmt.Sprintf("清理孤立证据文件 %d 个（保留 %d 个，%d 天前）",
				res.Removed, res.Kept, daysOld), "成功", ip)
	}
	return res, nil
}

// LegacyImportSummary 旧库导入摘要（整库替换语义，由 App 层编排连接生命周期）。
type LegacyImportSummary struct {
	CurrentBackup   string `json:"current_backup"`
	Projects        int    `json:"projects"`
	Users           int    `json:"users"`
	InterviewItems  int    `json:"interview_items"`
	HasLegacySchema bool   `json:"has_legacy_schema"`
}

// marshalForLog 供日志截断展示。
func marshalForLog(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
