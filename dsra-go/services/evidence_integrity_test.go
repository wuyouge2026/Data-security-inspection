package services

// evidence_integrity_test.go —— 回归：证据密文文件 SHA-256 入库 + 读取校验。
// 修复前证据密文为无认证 AES-CBC 且无落盘哈希，文件被篡改无留痕。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dsra-go/models"
)

// AUD-P1-06：数据密钥损坏时必须拒绝加密写（不得静默降级公开默认密钥）。
func TestAddEvidenceFailsClosedWhenKeyCorrupt(t *testing.T) {
	svc := newBundleTestServices(t)
	tmp := t.TempDir()
	if err := svc.Bootstrap(tmp); err != nil {
		t.Fatal(err)
	}
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "密钥fail-closed")
	keyPath := filepath.Join(tmp, "evidence", ".evidence_key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("corrupted-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(tmp, "ev-src.txt")
	if err := os.WriteFile(src, []byte("sensitive-material"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Evidence.AddEvidence(admin.ID, pid, 0, src, "")
	if err == nil || !strings.Contains(err.Error(), "密钥") {
		t.Fatalf("密钥损坏时 AddEvidence 必须拒绝且错误指向密钥问题（不得静默降级默认密钥）: %v", err)
	}
}

func TestEvidenceIntegrityHash(t *testing.T) {
	svc := newBundleTestServices(t)
	if err := svc.Bootstrap(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "证据完整性项目")
	items, _ := svc.Interviews.LoadItems("")
	if len(items) == 0 {
		t.Fatal("no interview items")
	}
	if err := svc.Interviews.SaveResults(admin.ID, pid, []models.InterviewResult{
		{ItemID: items[0].ID, TargetType: "企业", Result: "符合"},
	}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	results, _ := svc.Interviews.GetResults(pid)
	resultID := results[0].ID

	src := filepath.Join(t.TempDir(), "evidence.txt")
	if err := os.WriteFile(src, []byte("机密证据内容"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := svc.Evidence.AddEvidence(admin.ID, pid, resultID, src, "127.0.0.1")
	if err != nil {
		t.Fatalf("add evidence: %v", err)
	}
	if m.FileSHA256 == "" {
		t.Fatal("FileSHA256 should be recorded at upload")
	}

	// 读取成功（密文哈希与库内一致）
	plain, err := svc.Evidence.ReadDecrypted(m)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(plain) != "机密证据内容" {
		t.Errorf("plaintext = %q", plain)
	}

	// 篡改密文 → 读取必须报完整性错误
	raw, err := os.ReadFile(m.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)/2] ^= 0xFF
	if err := os.WriteFile(m.FilePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = svc.Evidence.ReadDecrypted(m)
	if err == nil || !strings.Contains(err.Error(), "完整性") {
		t.Fatalf("tampered evidence must fail integrity check, got: %v", err)
	}
}
