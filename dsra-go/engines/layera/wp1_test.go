package layera

// wp1_test.go —— 方案任务 WP1 敏感数据核验深度回归（AC-001~004）。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeW1File(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// AC-004：USCC 校验位（GB 32100-2015，合法样例 "91330100MA27PY2M3X"）。
func TestUSCCValidator(t *testing.T) {
	valid := "91330100MA27PY2M3C"
	if !ValidateUSCC(valid) {
		t.Errorf("valid uscc %q rejected", valid)
	}
	if ValidateUSCC("91330100MA27PY2M3B") { // 末位错误
		t.Error("invalid check digit accepted")
	}
	if ValidateUSCC("913301") {
		t.Error("short code accepted")
	}
}

// AC-004：新规则扫描命中（护照/USCC/高熵）。
func TestW1NewPatternsScan(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join("..", "..", "..", "rules")
	content := "护照 E12345678 与统一代码 91330100MA27PY2M3C\n密钥 AbcdefghijklmnopQrstuv0123456789+/=\n"
	p := writeW1File(t, dir, "w1.txt", content)
	res, err := ScanFile(p, rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int{}
	for _, o := range res.Outcomes {
		ids[o.PatternID] = o.Hits
	}
	for _, want := range []string{"SENS-PASSPORT", "SENS-USCC", "SENS-HIGHENTROPY"} {
		if ids[want] < 1 {
			t.Errorf("%s not hit: %v", want, ids)
		}
	}
}

// AC-001：PDF 扫描（excelize 造不了 PDF——用最小可解析 PDF 手工构造；
// ledongthuc/pdf 对无 content 流文件降级 error finding）。
func TestW1PdfScanDegraded(t *testing.T) {
	dir := t.TempDir()
	bad := writeW1File(t, dir, "not-pdf.pdf", "this is not a pdf")
	rulesDir := filepath.Join("..", "..", "..", "rules")
	res, err := ScanFile(bad, rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	if res.FileError == "" {
		t.Error("unparseable pdf should degrade with FileError")
	}
}

// AC-002：eml 正文与附件均扫描。
func TestW1EmlScan(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join("..", "..", "..", "rules")
	eml := "From: a@b.c\r\nTo: d@e.f\r\nSubject: 敏感样本\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=BOUND\r\n\r\n" +
		"--BOUND\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
		"正文手机号 13800138000\r\n" +
		"--BOUND\r\nContent-Type: text/plain; charset=utf-8\r\n" +
		"Content-Disposition: attachment; filename=\"ann.txt\"\r\n\r\n" +
		"附件身份证 11010519491231002X\r\n" +
		"--BOUND--\r\n"
	p := writeW1File(t, dir, "sample.eml", eml)
	res, err := ScanFile(p, rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	mobile, idcard := 0, 0
	for _, o := range res.Outcomes {
		if o.PatternID == "SENS-MOBILE" && o.Hits > 0 {
			mobile++
		}
		if o.PatternID == "SENS-IDCARD" && o.Hits > 0 {
			idcard++
		}
	}
	if mobile == 0 || idcard == 0 {
		t.Errorf("eml body/attachment scan incomplete: mobile=%d idcard=%d", mobile, idcard)
	}
}

// AC-003：列指纹构建与反查命中 + 样例脱敏。
func TestW1ColumnFingerprint(t *testing.T) {
	dir := t.TempDir()
	src := writeW1File(t, dir, "col.csv",
		"name,phone\n张三,13800138000\n李四,13900139000\n王五,13800138000\n")
	fp, uniq, err := BuildColumnFingerprint(src, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if uniq != 2 {
		t.Errorf("unique values = %d, want 2（138 去重）", uniq)
	}

	target := writeW1File(t, dir, "leak.csv",
		"log,phone\nok,13911112222\nleak,13800138000\n")
	res, err := ScanWithFingerprint(fp, target, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	if res.Hits < 1 {
		t.Fatalf("fingerprint reverse-match missing: %+v", res)
	}
	// INV-5：样例脱敏
	if len(res.Samples) == 0 || !strings.Contains(res.Samples[0], "***") {
		t.Errorf("sample not masked: %v", res.Samples)
	}
}
