package services

// bundle_test.go —— 交付包生成服务测试（manifest SHA-256 + ZipCrypto bundle）。

import (
	"os"
	"path/filepath"
	"testing"

	"dsra-go/core"
)

func newBundleTestServices(t *testing.T) *Services {
	dir := t.TempDir()
	t.Setenv("DSRA_RULES_DIR", "../../rules")
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令（审计修复 #4 后默认随机）
	db, err := core.MustOpen(filepath.Join(dir, "bundle.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	svc := New(db)
	if err := svc.Bootstrap(dir); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	return svc
}

func TestExportBundleEncrypted(t *testing.T) {
	svc := newBundleTestServices(t)
	dir := t.TempDir()
	f1 := filepath.Join(dir, "db-scan.json")
	f2 := filepath.Join(dir, "web-probe.csv")
	_ = os.WriteFile(f1, []byte(`{"findings": 3}`), 0o600)
	_ = os.WriteFile(f2, []byte("target,port\n1.2.3.4,443\n"), 0o600)

	outDir := filepath.Join(dir, "out")
	rep, err := svc.Bundle.ExportBundle(1, 1, []BundleSource{{Path: f1}, {Path: f2, Arc: "web-probe.csv"}},
		outDir, "bundle-pass-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Encrypted || rep.BundleZip == "" {
		t.Fatalf("report = %+v", rep)
	}
	// results/ 落盘
	for _, f := range rep.Files {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("missing result file %s", f)
		}
	}
	// manifest.json 存在且字段齐备
	mRaw, err := os.ReadFile(rep.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	m := string(mRaw)
	for _, want := range []string{`"format": "dsra-bundle"`, `"sha256"`, `"encrypted": true`, `results/db-scan.json`} {
		if !contains(m, want) {
			t.Errorf("manifest missing %q", want)
		}
	}
	// bundle.zip 存在且非空
	info, err := os.Stat(rep.BundleZip)
	if err != nil || info.Size() == 0 {
		t.Fatalf("bundle.zip bad: %v", err)
	}
}

func TestExportBundlePlain(t *testing.T) {
	svc := newBundleTestServices(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "a.json")
	_ = os.WriteFile(f, []byte(`{"x": 1}`), 0o600)
	outDir := filepath.Join(dir, "out")
	rep, err := svc.Bundle.ExportBundle(1, 1, []BundleSource{{Path: f}}, outDir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Encrypted {
		t.Error("plain bundle should not be encrypted")
	}
	if _, err := os.Stat(rep.BundleZip); err != nil {
		t.Fatal(err)
	}
}

func TestExportBundleEmpty(t *testing.T) {
	svc := newBundleTestServices(t)
	if _, err := svc.Bundle.ExportBundle(1, 1, nil, t.TempDir(), "pw", ""); err == nil {
		t.Error("empty sources should fail")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		(len(s) > 0 && indexOf(s, sub) >= 0))
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
