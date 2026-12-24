package services

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dsra-go/core"
	"dsra-go/models"
	"dsra-go/repositories"
)

// TestSystemService P5 系统管理回归：阈值/备份/校验/恢复语义/CSV 导出/孤立清理/旧库导入。
func TestSystemService(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令（审计修复 #4 后默认随机）
	dbPath := filepath.Join(dir, "sys.db")
	db, err := core.MustOpen(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	svc := New(db)
	svc.System.SetDBPath(dbPath)
	if err := svc.Bootstrap(dir); err != nil {
		t.Fatal(err)
	}
	admin, err := svc.Auth.Login("admin", "admin123", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// ---- 阈值配置（含防御与非法回退，对齐 riskengine.load_thresholds）----
	if err := svc.System.SetThresholds(admin.ID, 16, 6, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if th := svc.System.GetThresholds(); th.High != 16 || th.Medium != 6 {
		t.Fatalf("thresholds = %+v, want 16/6", th)
	}
	_ = svc.System.SetThresholds(admin.ID, 30, 6, "127.0.0.1") // 30 越界 → 回退默认 15
	if th := svc.System.GetThresholds(); th.High != 15 {
		t.Errorf("out-of-range high should fall back to 15, got %d", th.High)
	}
	_ = svc.System.SetThresholds(admin.ID, 15, 20, "127.0.0.1")
	if th := svc.System.GetThresholds(); th.Medium >= th.High {
		t.Errorf("defense failed: %+v (medium must < high)", th)
	}

	// ---- 项目（供证据外键）----
	pid, err := svc.Projects.Create(admin.ID, "系统测试项目", "测试单位", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// ---- 备份 → 变更 → 校验备份 → 覆盖恢复（语义验证）----
	backup := filepath.Join(dir, "backup.dbbak")
	if err := svc.System.BackupDatabase(admin.ID, backup, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	res, err := svc.System.ValidateBackup(backup)
	if err != nil || !res.Valid || !res.IntegrityOK {
		t.Fatalf("validate backup: %+v (err=%v)", res, err)
	}
	if res.Projects < 1 || res.Users < 1 {
		t.Fatalf("backup counts = %+v", res)
	}
	if _, err := svc.Projects.Create(admin.ID, "备份后新项目", "测试", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := svc.System.ReplaceCurrentDB(backup); err != nil {
		t.Fatal(err)
	}
	db2, err := core.MustOpen(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = db2.Close() }() // 临时库句柄释放，避免 TempDir 清理失败
	svc = New(db2)
	svc.System.SetDBPath(dbPath)
	projects, _ := svc.Projects.List()
	found := false
	for _, p := range projects {
		if p.Name == "备份后新项目" {
			found = true
		}
	}
	if found {
		t.Error("project created after backup should be gone after restore")
	}
	projects2, _ := svc.Projects.List()
	if len(projects2) == 0 {
		t.Error("backup project should exist after restore")
	}

	// ---- 孤立证据清理（孤儿删、在库留；需真实访谈结果支撑外键）----
	items, _ := svc.Interviews.LoadItems("")
	if len(items) == 0 {
		t.Fatal("no interview items (bootstrap)")
	}
	if err := svc.Interviews.SaveResults(admin.ID, pid, []models.InterviewResult{
		{ItemID: items[0].ID, TargetType: "企业", Result: "符合"},
	}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	results, _ := svc.Interviews.GetResults(pid)
	if len(results) == 0 {
		t.Fatal("no interview results")
	}
	resultID := results[0].ID

	evDir := filepath.Join(dir, "evidence")
	if err := os.MkdirAll(evDir, 0o755); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(evDir, "orphan.bin")
	kept := filepath.Join(evDir, "kept.bin")
	keyFile := filepath.Join(evDir, ".evidence_key")
	if err := os.WriteFile(orphan, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kept, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().AddDate(0, 0, -30)
	if err := os.Chtimes(orphan, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(kept, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keyFile, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Evidence.repo.SaveEvidenceMaterial(&models.EvidenceMaterial{
		ProjectID: pid, ResultID: resultID, FileName: "kept.bin", FilePath: kept, FileSize: 1,
	}); err != nil {
		t.Fatalf("register kept evidence: %v", err)
	}
	cr, err := svc.System.CleanupOrphanEvidence(admin.ID, 7, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if cr.Removed != 1 {
		t.Errorf("removed = %d, want 1 (orphan only)", cr.Removed)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Error("referenced evidence should be kept")
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Error("orphan should be removed")
	}
	// 回归：清理不得删掉证据加密密钥（P0：误删 .evidence_key 会致全部证据不可解密）
	if _, err := os.Stat(keyFile); err != nil {
		t.Error(".evidence_key must never be removed by cleanup")
	}
	if cr.Kept != 1 {
		t.Errorf("kept = %d, want 1 (referenced only; key file skipped silently)", cr.Kept)
	}

	// ---- 审计 CSV 导出 ----
	csvPath := filepath.Join(dir, "audit.csv")
	if err := svc.System.ExportAuditCSV(admin.ID, repositories.QueryLogQuery{Page: 1, PageSize: 100},
		csvPath, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), "\uFEFF") || !strings.Contains(string(raw), "操作类型") {
		t.Error("csv missing BOM or Chinese header")
	}
	if strings.Count(string(raw), "\n") < 2 {
		t.Error("csv rows too few")
	}

	// ---- 旧版 Python 库导入校验 ----
	legacy := filepath.Join("..", "testdata", "golden", "dsra_python.db")
	if _, err := os.Stat(legacy); err == nil {
		res, err := svc.System.ValidateBackup(legacy)
		if err != nil {
			t.Fatalf("legacy validate: %v", err)
		}
		if !res.HasLegacySchema {
			t.Error("legacy schema flag should be true for python-created db")
		}
		if res.Users < 1 || res.Projects < 1 {
			t.Errorf("legacy counts = %+v", res)
		}
	} else {
		t.Skipf("golden legacy db missing: %v", err)
	}

	// ---- 日志保留天数 ----
	if err := svc.System.SetLogRetentionDays(admin.ID, 730, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if d := svc.System.GetLogRetentionDays(); d != 730 {
		t.Errorf("retention = %d, want 730", d)
	}
	if err := svc.System.SetLogRetentionDays(admin.ID, 7, "127.0.0.1"); err == nil {
		t.Error("retention < 30 should fail")
	}
	_ = time.Now
}

// TestReplaceCurrentDBAtomic 回归：数据库替换必须原子完成且不留临时文件。
// 修复前截断覆写在恢复中断时会使主库半写、应用不可启动。
func TestReplaceCurrentDBAtomic(t *testing.T) {
	dir := t.TempDir()
	sys := &SystemService{} // 裸服务：dbPath 为空，SetDBPath 生效
	sys.SetDBPath(filepath.Join(dir, "db.sqlite"))
	if err := os.WriteFile(filepath.Join(dir, "db.sqlite"), []byte("OLD"), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "backup.db")
	if err := os.WriteFile(backup, []byte("NEW-CONTENT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sys.ReplaceCurrentDB(backup); err != nil {
		t.Fatal(err)
	}
	raw, rerr := os.ReadFile(filepath.Join(dir, "db.sqlite"))
	if rerr != nil || string(raw) != "NEW-CONTENT" {
		t.Errorf("db content = %q err=%v, want NEW-CONTENT", raw, rerr)
	}
	if _, err := os.Stat(filepath.Join(dir, "db.sqlite.restore-tmp")); !os.IsNotExist(err) {
		t.Error("restore-tmp should not remain after atomic replace")
	}
}
