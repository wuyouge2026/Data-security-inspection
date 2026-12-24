package crypto

import (
	"os"
	"strings"
	"testing"
)

// TestVerifyPythonBcryptHash 校验 Python 版（bcrypt 库 cost12）生成的口令哈希。
func TestVerifyPythonBcryptHash(t *testing.T) {
	data, err := os.ReadFile("../testdata/golden/bcrypt_hash.txt")
	if err != nil {
		t.Fatalf("missing golden fixture (run scripts/gen_fixtures.py): %v", err)
	}
	hash := strings.TrimSpace(string(data))
	if !VerifyPassword("Dsra@2026", hash) {
		t.Error("python bcrypt hash not verified by go")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Error("wrong password should not verify")
	}
}

// TestHashVerifyRoundtrip Go 自产哈希往返。
func TestHashVerifyRoundtrip(t *testing.T) {
	h, err := HashPassword("admin123")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword("admin123", h) {
		t.Error("self hash verify failed")
	}
	// bcrypt 前缀 $2a$/$2b$ 均为合法 bcrypt 表示
	if !strings.HasPrefix(h, "$2") {
		t.Errorf("unexpected bcrypt format: %s", h)
	}
}
