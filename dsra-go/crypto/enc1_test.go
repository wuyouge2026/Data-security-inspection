package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestDeriveKeyMatchesPython PBKDF2 派生密钥与 Python 版逐字节一致。
func TestDeriveKeyMatchesPython(t *testing.T) {
	wantHex := readGolden(t, "pbkdf2_key.hex")
	got := DeriveDefaultKey()
	if strings.TrimSpace(wantHex) != toHex(got) {
		t.Errorf("derived key mismatch:\n got %s\nwant %s", toHex(got), strings.TrimSpace(wantHex))
	}
}

// TestDecryptPythonEnc1File 解密 Python 版（PyCryptodome）生成的 DSRA-ENC1 证据文件。
func TestDecryptPythonEnc1File(t *testing.T) {
	plain, err := ReadEncryptedFile("../testdata/golden/enc1_sample.bin", DeriveDefaultKey())
	if err != nil {
		t.Fatalf("decrypt python enc1 file: %v", err)
	}
	want := "DSRA-GO-INTEROP-TEST-2026-11-09 中文兼容测试 OK"
	if string(plain) != want {
		t.Errorf("decrypted = %q, want %q", plain, want)
	}
}

// TestLoadOrCreateDataKeyCorruptKeyFailClosed 回归：密钥文件损坏时必须 fail-closed，
// 保留损坏文件供恢复，禁止静默重新生成覆盖（否则历史密文永久不可解密）。
func TestLoadOrCreateDataKeyCorruptKeyFailClosed(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, ".evidence_key")
	if err := os.WriteFile(keyPath, []byte("short-and-corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateDataKey(keyPath); err == nil {
		t.Fatal("corrupt key must fail closed, got nil error")
	}
	raw, rerr := os.ReadFile(keyPath)
	if rerr != nil || string(raw) != "short-and-corrupt" {
		t.Errorf("corrupt key file must be preserved, got err=%v content=%q", rerr, raw)
	}
	matches, _ := filepath.Glob(keyPath + ".corrupt-*")
	if len(matches) != 1 {
		t.Fatalf("corrupt backup copy not saved: %v", matches)
	}
	// 密钥不存在时正常创建路径不受影响
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	// 残留的 corrupt 备份不能干扰新钥创建
	if err := os.Remove(matches[0]); err != nil {
		t.Fatal(err)
	}
	k, err := LoadOrCreateDataKey(keyPath)
	if err != nil || len(k) != dataKeyFileLen {
		t.Fatalf("fresh create failed: len=%d err=%v", len(k), err)
	}
}

// TestLoadOrCreateDataKeyUnreadableFailClosed 回归：密钥文件存在但不可读时
// 禁止覆盖重生成。
func TestLoadOrCreateDataKeyUnreadableFailClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("read-permission simulation unreliable on Windows")
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, ".evidence_key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(keyPath, 0o600) }()
	if _, err := LoadOrCreateDataKey(keyPath); err == nil {
		t.Fatal("unreadable key must fail closed")
	}
	raw, _ := os.ReadFile(keyPath)
	if len(raw) != 32 {
		t.Error("existing key file must not be overwritten")
	}
}

// TestSealOpenRoundtrip Go 自产密文往返。
func TestSealOpenRoundtrip(t *testing.T) {
	key := DeriveDefaultKey()
	payload, err := SealFilePayload([]byte("往返测试 data\x00\x01binary"), key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(payload, []byte(Magic)) {
		t.Fatal("payload missing magic")
	}
	plain, err := OpenFilePayload(payload, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, []byte("往返测试 data\x00\x01binary")) {
		t.Errorf("roundtrip mismatch: %q", plain)
	}
	// 错误解密必须失败（错误密钥）
	if _, err := OpenFilePayload(payload, DeriveKey("wrong")); err == nil {
		t.Error("decrypt with wrong key should fail")
	}
	// 非加密负载报错（对齐 Python ValueError 语义）
	if _, err := OpenFilePayload([]byte("plain text"), key); err == nil {
		t.Error("non-encrypted payload should error")
	}
}

// TestPlaintextCompat 历史明文证据文件原样读取（兼容语义）。
func TestPlaintextCompat(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/plain.txt"
	if err := os.WriteFile(p, []byte("历史明文"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadEncryptedFile(p, DeriveDefaultKey())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "历史明文" {
		t.Errorf("plaintext compat = %q", got)
	}
}

func readGolden(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../testdata/golden/" + name)
	if err != nil {
		t.Fatalf("missing golden fixture %s (run scripts/gen_fixtures.py): %v", name, err)
	}
	return string(data)
}

func toHex(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, x := range b {
		out = append(out, hexdigits[x>>4], hexdigits[x&0x0f])
	}
	return string(out)
}
