package crypto

// zipcrypto_test.go —— ZipCrypto 写入器测试 + Python zipfile 解密互验。
//
// Python zipfile 严格按 PKWARE APPNOTE 解密读取（与 WinRAR/7-Zip 同口径），
// 因此"Python zipfile 可解密 + CRC 正确"即可证明交付包可被主流工具打开。

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestZipCryptoRoundTripPy 自洽打包 → Python zipfile 解密读取 + CRC 校验。
func TestZipCryptoRoundTripPy(t *testing.T) {
	pythonBin, err := exec.LookPath("python")
	if err != nil {
		t.Skip("python not available")
	}
	dir := t.TempDir()
	f1 := filepath.Join(dir, "results_scan.json")
	f2 := filepath.Join(dir, "报告说明.txt")
	_ = os.WriteFile(f1, []byte(`{"tool": "db-scan", "findings": [1, 2, 3]}`), 0o600)
	_ = os.WriteFile(f2, []byte("交付包内容示例（中文名称）"), 0o600)
	outZip := filepath.Join(dir, "bundle.zip")
	if err := CreateEncryptedZip([]ZipEntry{{Src: f1}, {Src: f2, Arc: "sub/报告说明.txt"}},
		outZip, "交付口令@2026", ""); err != nil {
		t.Fatal(err)
	}

	script := `
import sys, zipfile
zf = zipfile.ZipFile(sys.argv[1])
infos = zf.infolist()
assert len(infos) == 2, infos
names = sorted(i.filename for i in infos)
assert names == ["results_scan.json", "sub/报告说明.txt"], names
d1 = zf.read("results_scan.json", pwd=sys.argv[2].encode("utf-8"))
assert d1 == b'{"tool": "db-scan", "findings": [1, 2, 3]}', d1
d2 = zf.read("sub/报告说明.txt", pwd=sys.argv[2].encode("utf-8"))
assert "交付包内容示例".encode("utf-8") in d2
# CRC 由 zipfile.read 自动校验（BadZipFile/CRC 异常会抛出）
print("PY-ZIP-OK")
`
	if err := runPython(pythonBin, script, outZip, "交付口令@2026"); err != nil {
		t.Fatalf("python zipfile verify failed: %v", err)
	}
}

// TestZipCryptoWrongPassword 错误口令：Python 解密应失败。
func TestZipCryptoWrongPassword(t *testing.T) {
	pythonBin, err := exec.LookPath("python")
	if err != nil {
		t.Skip("python not available")
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "a.txt")
	_ = os.WriteFile(f, []byte("secret data"), 0o600)
	outZip := filepath.Join(dir, "a.zip")
	if err := CreateEncryptedZip([]ZipEntry{{Src: f}}, outZip, "right-pw", ""); err != nil {
		t.Fatal(err)
	}
	script := `
import sys, zipfile
zf = zipfile.ZipFile(sys.argv[1])
try:
    zf.read("a.txt", pwd=sys.argv[2].encode("utf-8"))
except Exception:
    print("PY-WRONGPW-OK")
else:
    sys.exit(2)
`
	if err := runPython(pythonBin, script, outZip, "wrong-pw"); err != nil {
		t.Fatalf("wrong password should fail decryption: %v", err)
	}
}

// TestZipCryptoEmptyPassword 空口令拒绝。
func TestZipCryptoEmptyPassword(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "a.txt")
	_ = os.WriteFile(f, []byte("x"), 0o600)
	if err := CreateEncryptedZip([]ZipEntry{{Src: f}}, filepath.Join(dir, "a.zip"), "", ""); err == nil {
		t.Error("empty password should fail")
	}
	if err := CreateEncryptedZip(nil, filepath.Join(dir, "b.zip"), "pw", ""); err == nil {
		t.Error("no files should fail")
	}
}
