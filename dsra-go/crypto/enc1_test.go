package crypto

import (
	"bytes"
	"os"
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
