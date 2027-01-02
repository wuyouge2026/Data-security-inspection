package crypto

// rulepack_test.go —— 规则包签名全生命周期测试 + Python 双向互验。
//
// 互验策略：
//	1) Go 生成密钥对/签名包 → Python(PyCryptodome) 验签（公钥 PKCS#1 兼容证明）
//	2) Python 生成签名包 → Go VerifyRulePackage 验签（PKCS#1v15+SHA256 兼容证明）

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// TestRulePackageLifecycle 自洽：keygen → build → verify → install → rollback → status。
func TestRulePackageLifecycle(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "rule_sign_private.pem")
	pub := filepath.Join(dir, "rule_sign_public.pem")

	kp, err := GenerateRuleKeypair(priv, pub, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if kp["private"] == "" || kp["public"] == "" {
		t.Fatalf("keypair = %+v", kp)
	}

	// 构造白名单内规则文件
	rulesDir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	r1 := filepath.Join(rulesDir, "sensitive_patterns.json")
	r2 := filepath.Join(rulesDir, "weak_passwords.txt")
	_ = os.WriteFile(r1, []byte(`[{"id":"SENS-TEST","regex":"secret-\\d+"}]`), 0o644)
	_ = os.WriteFile(r2, []byte("root\n123456\n"), 0o644)

	outZip := filepath.Join(dir, "rulepkg-1.2.0.zip")
	abs, err := BuildRulePackage("测试规则包", "1.2.0", []string{r1, r2}, outZip, priv, pub, true, "")
	if err != nil {
		t.Fatal(err)
	}
	if abs != outZip {
		t.Errorf("abs = %q", abs)
	}

	// 校验（包内 public.pem）
	rep := VerifyRulePackage(outZip, "", pub)
	if !rep.OK {
		t.Fatalf("verify failed: %v", rep.Errors)
	}
	if rep.Manifest.PackageVersion != "1.2.0" || len(rep.Manifest.Files) != 2 {
		t.Errorf("manifest = %+v", rep.Manifest)
	}

	// 白名单外文件拒绝
	badFile := filepath.Join(dir, "evil.json")
	_ = os.WriteFile(badFile, []byte("{}"), 0o644)
	if _, err := BuildRulePackage("x", "1", []string{badFile}, filepath.Join(dir, "bad.zip"), priv, pub, false, ""); err == nil {
		t.Error("non-whitelist file should be rejected")
	}

	// 安装（r1 已存在 → 备份；r2 新增 → 记录 existed=false）
	_ = os.WriteFile(r1, []byte(`[{"id":"OLD-VERSION"}]`), 0o644) // 旧内容，将被覆盖
	inst, err := InstallRulePackage(outZip, rulesDir, pub)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if inst["ok"] != true || inst["name"] != "测试规则包" {
		t.Errorf("install report = %+v", inst)
	}
	got1, _ := os.ReadFile(r1)
	if string(got1) != `[{"id":"SENS-TEST","regex":"secret-\\d+"}]` {
		t.Errorf("r1 content not replaced: %q", got1)
	}

	// 回滚：r1 恢复旧内容、r2 删除
	rb, err := RollbackRulePackage(rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	if rb["ok"] != true {
		t.Errorf("rollback = %+v", rb)
	}
	got1b, _ := os.ReadFile(r1)
	if string(got1b) != `[{"id":"OLD-VERSION"}]` {
		t.Errorf("r1 not restored: %q", got1b)
	}
	// r2 安装前已存在 → 回滚应恢复原内容（而非删除）
	got2, _ := os.ReadFile(r2)
	if string(got2) != "root\n123456\n" {
		t.Errorf("r2 not restored: %q", got2)
	}

	// 无安装记录时回滚报错
	if _, err := RollbackRulePackage(rulesDir); err == nil {
		t.Error("rollback without active install should fail")
	}

	// 状态
	st := RulePackageStatus(rulesDir)
	if st["allowed_files"] == nil {
		t.Errorf("status = %+v", st)
	}
}

// TestRulePackageGoSignPyVerify Go 签名 → Python 验签（双向互验方向 1）。
func TestRulePackageGoSignPyVerify(t *testing.T) {
	pythonBin, err := exec.LookPath("python")
	if err != nil {
		t.Skip("python not available")
	}
	dir := t.TempDir()
	priv := filepath.Join(dir, "k.pem")
	pub := filepath.Join(dir, "kpub.pem")
	if _, err := GenerateRuleKeypair(priv, pub, 2048); err != nil {
		t.Fatal(err)
	}
	r1 := filepath.Join(dir, "tls_config.json")
	_ = os.WriteFile(r1, []byte(`{"min_version": "TLSv1.2"}`), 0o644)
	outZip := filepath.Join(dir, "pkg.zip")
	if _, err := BuildRulePackage("互验包", "0.1", []string{r1}, outZip, priv, pub, true, ""); err != nil {
		t.Fatal(err)
	}

	script := `
import base64, hashlib, json, sys, zipfile
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
zf = zipfile.ZipFile(sys.argv[1])
mb = zf.read("manifest.json")
sig = base64.b64decode(zf.read("manifest.sig").strip())
pub = RSA.import_key(zf.read("public.pem"))
pkcs1_15.new(pub).verify(SHA256.new(mb), sig)
manifest = json.loads(mb.decode("utf-8"))
assert manifest["format"] == "dsra-rulepkg"
assert zf.read("tls_config.json") == b'{"min_version": "TLSv1.2"}'
print("PY-VERIFY-OK")
`
	if err := runPython(pythonBin, script, outZip); err != nil {
		t.Fatalf("python verify failed: %v", err)
	}
}

// TestRulePackagePySignGoVerify Python 签名 → Go 验签（双向互验方向 2）。
// AUD-P1-07：包内自带公钥不得架空信任锚——与锚不一致必须拒绝。
func TestVerifyRulePackageRejectsForeignInPackKey(t *testing.T) {
	dir := t.TempDir()
	atkPriv := filepath.Join(dir, "atk_private.pem")
	atkPub := filepath.Join(dir, "atk_public.pem")
	if _, err := GenerateRuleKeypair(atkPriv, atkPub, 2048); err != nil {
		t.Fatal(err)
	}
	anchorPriv := filepath.Join(dir, "anchor_private.pem")
	anchorPub := filepath.Join(dir, "anchor_public.pem")
	if _, err := GenerateRuleKeypair(anchorPriv, anchorPub, 2048); err != nil {
		t.Fatal(err)
	}
	rulesDir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	r1 := filepath.Join(rulesDir, "weak_passwords.txt")
	_ = os.WriteFile(r1, []byte("root\n"), 0o644)
	outZip := filepath.Join(dir, "attacker-signed.zip")
	if _, err := BuildRulePackage("投毒包", "1.0", []string{r1}, outZip, atkPriv, atkPub, true, ""); err != nil {
		t.Fatal(err)
	}
	// 有信任锚（软件方公钥）→ 必须拒绝
	if rep := VerifyRulePackage(outZip, "", anchorPub); rep.OK {
		t.Fatalf("包内自带攻击者公钥应被信任锚拒绝: %+v", rep)
	}
	// 无信任锚 → 包内公钥不可自证，同样拒绝
	if rep := VerifyRulePackage(outZip, "", ""); rep.OK {
		t.Fatal("无信任锚时包内自带公钥应被拒绝")
	}
	// 正向：包内公钥与信任锚一致 → 通过
	okZip := filepath.Join(dir, "ok.zip")
	if _, err := BuildRulePackage("正常包", "1.0", []string{r1}, okZip, anchorPriv, anchorPub, true, ""); err != nil {
		t.Fatal(err)
	}
	rep := VerifyRulePackage(okZip, "", anchorPub)
	if !rep.OK {
		t.Fatalf("包内公钥与信任锚一致的包应通过: %v", rep.Errors)
	}
}

func TestRulePackagePySignGoVerify(t *testing.T) {
	pythonBin, err := exec.LookPath("python")
	if err != nil {
		t.Skip("python not available")
	}
	dir := t.TempDir()
	pub := filepath.Join(dir, "kpub.pem") // Python 脚本导出公钥到此处（AUD-P1-07 后作为显式验签公钥）
	r1 := filepath.Join(dir, "log_field_maps.json")
	_ = os.WriteFile(r1, []byte(`{"field": "map"}`), 0o644)
	outZip := filepath.Join(dir, "pypkg.zip")

	script := `
import base64, hashlib, io, json, os, sys, zipfile
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
out_zip, src_file, pub_out = sys.argv[1], sys.argv[2], sys.argv[3]
key = RSA.generate(2048)
files = {"log_field_maps.json": hashlib.sha256(open(src_file, "rb").read()).hexdigest()}
manifest = {"format": "dsra-rulepkg", "version": "1.0", "name": "py-pkg",
            "package_version": "9.9", "created_at": "2026-12-04 10:00:00", "files": files}
mb = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
sig = pkcs1_15.new(key).sign(SHA256.new(mb))
with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("manifest.json", mb)
    zf.writestr("manifest.sig", base64.b64encode(sig).decode("ascii"))
    zf.writestr("public.pem", key.publickey().export_key())
    zf.writestr("log_field_maps.json", open(src_file, "rb").read())
    open(pub_out, "wb").write(key.publickey().export_key())
print("PY-SIGN-OK")
`
	if err := runPython(pythonBin, script, outZip, r1, pub); err != nil {
		t.Fatalf("python sign failed: %v", err)
	}

	// AUD-P1-07：包内公钥不再作为信任来源——互验改用显式公钥路径。
	rep := VerifyRulePackage(outZip, pub, "")
	if !rep.OK {
		t.Fatalf("go verify python package failed: %v", rep.Errors)
	}
	if rep.Manifest.PackageVersion != "9.9" || rep.PublicKey != pub {
		t.Errorf("report = %+v", rep)
	}
}

type outputErr struct{ detail string }

func (e *outputErr) Error() string { return e.detail }

func errOutput(out []byte, err error) error {
	return &outputErr{detail: err.Error() + ": " + string(out)}
}

func bytesContainsFold(b, sub []byte) bool {
	return bytes.Contains(b, sub)
}

func runPython(pythonBin, script string, args ...string) error {
	dir, err := os.MkdirTemp("", "rulepkg-py")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	py := filepath.Join(dir, "script.py")
	if err := os.WriteFile(py, []byte(script), 0o600); err != nil {
		return err
	}
	argv := append([]string{py}, args...)
	cmd := exec.Command(pythonBin, argv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return errOutput(out, err)
	}
	if runtime.GOOS == "windows" && len(out) > 0 && !bytesContainsFold(out, []byte("OK")) {
		return errOutput(out, err)
	}
	return nil
}
