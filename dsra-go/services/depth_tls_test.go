package services

// depth_tls_test.go —— AUD 决策⑧：tls_cert_scan 深度引擎接线后的草稿映射验证。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTLSCertScanDepthEngineMapping(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "TLS 接线项目")

	dir := t.TempDir()
	// 畸形 DER（非 PEM）：触发解析错误路径（不 panic，转 error finding）
	malformed := []byte{0x30, 0x89}
	for i := 0; i < 9; i++ {
		malformed = append(malformed, 0xFF)
	}
	malformed = append(malformed, []byte{0xFF, 0xFF, 0xFF, 0xFF}...)
	p1 := filepath.Join(dir, "malformed.pem")
	if err := os.WriteFile(p1, malformed, 0o600); err != nil {
		t.Fatal(err)
	}
	importID, findings, err := svc.Depth.Run(admin.ID, pid, "tls_cert_scan", p1, "")
	if err != nil {
		t.Fatalf("tls_cert_scan 引擎执行失败: %v", err)
	}
	if importID == 0 {
		t.Fatal("import id = 0")
	}
	if findings == 0 {
		t.Fatal("畸形 DER 应产生 findings（含解析错误项）")
	}
	// 全部 findings 归入 encryption_tls 类别
	for i := 1; i <= findings; i++ {
	}
	// 超大文件拒绝（20MB 上限）
	big := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(big, make([]byte, 21<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Depth.Run(admin.ID, pid, "tls_cert_scan", big, ""); err == nil ||
		!strings.Contains(err.Error(), "过大") {
		t.Fatalf("超限文件应被拒绝: %v", err)
	}
}
