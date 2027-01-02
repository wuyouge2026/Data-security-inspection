package crypto

// evipack_test.go —— 取证包（DSRA-EVI1）单元测试与 Python 版互验。
//
// 互验策略：tests/evi_gen.py（若存在）用 Python pycryptodome 按同格式生成
// 黄金样例 evi_golden.evi，本测试解密校验逐字节兼容（格式/链式哈希/口令派生）。

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func writeTemp(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestEVIRoundTrip 自洽：打包 → 校验通过；篡改 → root_hash 失败；错口令 → 解密失败。
func TestEVIRoundTrip(t *testing.T) {
	dir := t.TempDir()
	f1 := writeTemp(t, dir, "evidence_a.txt", "评估证据 A：身份证 11010519491231002X")
	f2 := writeTemp(t, dir, "evidence_b.json", `{"finding": "弱口令", "user": "root"}`)
	out := filepath.Join(dir, "bundle.evi")

	abs, err := BuildEVI([]EVISource{{Src: f1}, {Src: f2, Arc: "sub/evidence_b.json"}},
		out, "评估#口令2026", map[string]any{"project": "P-2026-001"})
	if err != nil {
		t.Fatal(err)
	}
	if abs != out {
		t.Errorf("abs path = %q", abs)
	}

	res := VerifyEVI(out, "评估#口令2026")
	if !res.OK {
		t.Fatalf("verify failed: %v", res.Errors)
	}
	if len(res.Files) != 2 || res.Files[0].Path != "evidence_a.txt" {
		t.Errorf("files = %+v", res.Files)
	}
	if res.Manifest.Format != "dsra-evi" || res.Manifest.RootHash == "" {
		t.Errorf("manifest = %+v", res.Manifest)
	}
	// 链式顺序：第二条的 prev_hash = 第一条的 hash
	if res.Manifest.Entries[1].PrevHash != res.Manifest.Entries[0].Hash {
		t.Errorf("chain broken: %+v", res.Manifest.Entries)
	}

	// 篡改单字节 → 校验失败
	raw, _ := os.ReadFile(out)
	raw[len(raw)-1] ^= 0x01
	tampered := filepath.Join(dir, "tampered.evi")
	_ = os.WriteFile(tampered, raw, 0o600)
	if res2 := VerifyEVI(tampered, "评估#口令2026"); res2.OK {
		t.Error("tampered bundle should fail verification")
	}

	// 错误口令 → 解密失败
	if res3 := VerifyEVI(out, "wrong-password"); res3.OK {
		t.Error("wrong password should fail")
	}
}

// AUD 决策⑦：EVI2 roundtrip + 篡改检出 + EVI1 旧包兼容读取。
func TestEVI2RoundTripAndTamper(t *testing.T) {
	dir := t.TempDir()
	s1 := filepath.Join(dir, "a.txt")
	s2 := filepath.Join(dir, "b.json")
	os.WriteFile(s1, []byte("证据材料一"), 0o600)
	os.WriteFile(s2, []byte(`{"k":"v"}`), 0o600)
	out := filepath.Join(dir, "evidence.evi")
	if _, err := BuildEVI2([]EVISource{{Src: s1}, {Src: s2, Arc: "b.json"}}, out, "Str0ng#Pass!", map[string]any{"p": 1}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	if !bytes.HasPrefix(raw, []byte(EVIMagic2)) {
		t.Fatal("EVI2 magic missing")
	}
	res := VerifyEVI(out, "Str0ng#Pass!")
	if !res.OK || len(res.Files) != 2 {
		t.Fatalf("EVI2 verify = %+v", res)
	}
	// 篡改：密文区域单字节翻转（GCM 认证标签应检出）
	tampered := append([]byte{}, raw...)
	tampered[len(tampered)-5] ^= 0xFF
	tpath := filepath.Join(dir, "tampered.evi")
	os.WriteFile(tpath, tampered, 0o600)
	if res := VerifyEVI(tpath, "Str0ng#Pass!"); res.OK {
		t.Fatal("篡改后的 EVI2 包不应通过校验")
	}
	// 错误口令
	if res := VerifyEVI(out, "wrong-pass"); res.OK {
		t.Fatal("错误口令不应通过")
	}
}

// TestEVI1LegacyStillReadable EVI1 归档包在新读取链路兼容。
func TestEVI1LegacyStillReadable(t *testing.T) {
	dir := t.TempDir()
	s1 := filepath.Join(dir, "legacy.txt")
	os.WriteFile(s1, []byte("历史归档"), 0o600)
	out := filepath.Join(dir, "legacy.evi")
	if _, err := BuildEVI([]EVISource{{Src: s1}}, out, "Legacy#Pass1", nil); err != nil {
		t.Fatal(err)
	}
	res := VerifyEVI(out, "Legacy#Pass1")
	if !res.OK || len(res.Files) != 1 {
		t.Fatalf("EVI1 verify = %+v", res)
	}
}

// TestEVIEmptyPassword / TestEVINoFiles 边界校验。
func TestEVIEmptyPassword(t *testing.T) {
	if _, err := BuildEVI([]EVISource{{Src: "x"}}, "out.evi", "", nil); err == nil {
		t.Error("empty password should fail")
	}
}
func TestEVINoFiles(t *testing.T) {
	if _, err := BuildEVI(nil, filepath.Join(t.TempDir(), "out.evi"), "pw", nil); err == nil {
		t.Error("no files should fail")
	}
}

// TestEVIPythonParity Python 侧生成的黄金样例可被 Go 解密校验（字节级兼容）。
func TestEVIPythonParity(t *testing.T) {
	golden := filepath.Join("..", "testdata", "golden", "evi_golden.evi")
	if _, err := os.Stat(golden); err != nil {
		t.Skip("evi_golden.evi 未生成（运行 python scripts/gen_fixtures.py 或 evi_gen.py）")
	}
	res := VerifyEVI(golden, "golden-pass-2026")
	if !res.OK {
		t.Fatalf("python golden verify failed: %v", res.Errors)
	}
	if len(res.Files) != 2 {
		t.Errorf("files = %+v, want 2", res.Files)
	}
}
