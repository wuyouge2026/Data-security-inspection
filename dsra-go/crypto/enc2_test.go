package crypto

// enc2_test.go —— DSRA-ENC2（AES-256-GCM 认证加密）回归：
// ① 新写入格式为 ENC2 且可解密 ② 篡改密文/nonce/标签任一字节即失败
// ③ ENC1 历史文件仍可读（Python 兼容）④ Python ENC1 金样兼容不受影响。

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteEncryptedFileProducesENC2(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ev.enc")
	if err := WriteEncryptedFile(path, []byte("机密评估材料"), bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), Magic2) {
		t.Fatalf("new writes must use DSRA-ENC2 (authenticated), got prefix %q", raw[:12])
	}
}

func TestENC2RoundtripAndTamperDetection(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	payload, err := SealFilePayloadV2([]byte("认证加密往返测试 \x00\x01binary"), key)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := OpenFilePayloadV2(payload, key)
	if err != nil || string(plain) != "认证加密往返测试 \x00\x01binary" {
		t.Fatalf("roundtrip: %v %q", err, plain)
	}

	// 篡改密文主体/nonce/标签任一字节 → GCM 认证失败
	for _, pos := range []int{len(Magic2), len(Magic2) + 6, len(payload) - 1} {
		tampered := append([]byte{}, payload...)
		tampered[pos] ^= 0xFF
		if _, err := OpenFilePayloadV2(tampered, key); err == nil {
			t.Fatalf("tampered byte at %d must fail GCM auth", pos)
		}
	}
	// 错误密钥 → 失败
	if _, err := OpenFilePayloadV2(payload, bytes.Repeat([]byte{1}, 32)); err == nil {
		t.Fatal("wrong key must fail")
	}
}

func TestReadEncryptedFileCompatPrefersENC2(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ev2.enc")
	key := bytes.Repeat([]byte{5}, 32)
	if err := WriteEncryptedFile(path, []byte("ENC2 内容"), key); err != nil {
		t.Fatal(err)
	}
	plain, err := ReadEncryptedFileCompat(path, key)
	if err != nil || string(plain) != "ENC2 内容" {
		t.Fatalf("ENC2 read: %v %q", err, plain)
	}
	// 篡改 → 拒绝
	raw, _ := os.ReadFile(path)
	raw[len(raw)-1] ^= 0xFF
	_ = os.WriteFile(path, raw, 0o600)
	if _, err := ReadEncryptedFileCompat(path, key); err == nil {
		t.Fatal("tampered ENC2 must fail")
	}
}

func TestENC1LegacyStillReadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy.enc")
	key := bytes.Repeat([]byte{3}, 32)
	if err := os.WriteFile(path, func() []byte {
		p, _ := SealFilePayload([]byte("旧版 ENC1 内容"), key)
		return p
	}(), 0o600); err != nil {
		t.Fatal(err)
	}
	plain, err := ReadEncryptedFileCompat(path, key)
	if err != nil || string(plain) != "旧版 ENC1 内容" {
		t.Fatalf("ENC1 compat read: %v %q", err, plain)
	}
}
