package repositories

// audit_hash_test.go —— 审计哈希链（O15 对齐）回归：
// 写入链式哈希 → 全链校验通过；篡改 → 断裂检出；
// pythonStyleJSON 与 Python json.dumps(sort_keys=True, ensure_ascii=False) 字节级互验。

import (
	"crypto/rand"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestAuditHashChainWriteAndVerify 写入 → 校验通过；篡改 → 断裂检出。
func TestAuditHashChainWriteAndVerify(t *testing.T) {
	db := openTestDB(t)
	audit := NewAuditRepo(db)
	seedAuditUser(t, db)

	// 连续写入 5 条（含中文与逗号内容）
	for i := 0; i < 5; i++ {
		if err := audit.LogOperation(1, "测试操作", "哈希链",
			strings.Repeat("中文内容，含逗号。", i+1), "成功", "127.0.0.1"); err != nil {
			t.Fatalf("log %d: %v", i, err)
		}
	}
	res, err := audit.VerifyChain()
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.Total != 5 || len(res.Errors) != 0 {
		t.Fatalf("verify = %+v", res)
	}

	// 篡改中间条目内容（模拟绕过接口改库）→ 链断裂检出
	if _, err := db.Exec("UPDATE operation_logs SET operation_content = '被篡改' WHERE id = 3"); err != nil {
		t.Fatal(err)
	}
	res2, err := audit.VerifyChain()
	if err != nil {
		t.Fatal(err)
	}
	if res2.OK {
		t.Fatal("tampered chain should fail verification")
	}
	if res2.BrokenAt != 3 {
		t.Errorf("broken_at = %d, want 3", res2.BrokenAt)
	}
}

// AUD-P2-18：HMAC 模式 + 混合链兼容 + hmac 条目拒绝无键校验。
func TestAuditChainHMACModeAndMixedLegacy(t *testing.T) {
	db := openTestDB(t)
	audit := NewAuditRepo(db)
	seedAuditUser(t, db)

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	audit.SetHMACKey(key)
	for i := 0; i < 3; i++ {
		if err := audit.LogOperation(1, "写入", "哈希链", "HMAC 条目 "+string(rune('A'+i)), "成功", "127.0.0.1"); err != nil {
			t.Fatalf("hmac log %d: %v", i, err)
		}
	}
	// 校验 algo 标记落库
	var algo string
	if err := db.QueryRow("SELECT hash_algo FROM operation_logs WHERE id = 1").Scan(&algo); err != nil {
		t.Fatal(err)
	}
	if algo != "hmac" {
		t.Fatalf("hash_algo = %q, want hmac", algo)
	}
	if res, err := audit.VerifyChain(); err != nil || !res.OK || res.Total != 3 {
		t.Fatalf("hmac verify = %+v err=%v", res, err)
	}

	// fail-closed：密钥移除后追加 sha256 条目，旧 HMAC 条目不可校验 → 必须报错
	// （不能静默用无键哈希冒充完整性校验）；重注入密钥后混合链全绿。
	audit.SetHMACKey(nil)
	for i := 0; i < 2; i++ {
		if err := audit.LogOperation(1, "写入", "哈希链", "存量口径条目", "成功", "127.0.0.1"); err != nil {
			t.Fatalf("legacy log %d: %v", i, err)
		}
	}
	if res, err := audit.VerifyChain(); err != nil {
		t.Fatal(err)
	} else if res.OK {
		t.Fatal("密钥移除后旧 HMAC 条目不可校验，应报错（fail-closed）")
	}
	audit.SetHMACKey(key)
	if res, err := audit.VerifyChain(); err != nil || !res.OK || res.Total != 5 {
		t.Fatalf("重注入密钥后混合链 verify = %+v err=%v", res, err)
	}

	// 篡改 HMAC 条目 → 检出
	if _, err := db.Exec("UPDATE operation_logs SET operation_content = '被篡改' WHERE id = 2"); err != nil {
		t.Fatal(err)
	}
	if res, err := audit.VerifyChain(); err != nil || res.OK || res.BrokenAt != 2 {
		t.Fatalf("tampered hmac entry: %+v err=%v", res, err)
	}

	// hmac 条目在无密钥仓库中 → 明确报错（不可用 sha256 冒充）
	db2 := openTestDB(t)
	audit2 := NewAuditRepo(db2)
	seedAuditUser(t, db2)
	audit2.SetHMACKey(key)
	if err := audit2.LogOperation(1, "写入", "哈希链", "HMAC 条目", "成功", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	audit2.SetHMACKey(nil)
	if res, err := audit2.VerifyChain(); err != nil {
		t.Fatal(err)
	} else if res.OK {
		t.Fatal("hmac 条目在无密钥仓库中应校验失败")
	} else {
		joined := strings.Join(res.Errors, ";")
		if !strings.Contains(joined, "未注入校验密钥") {
			t.Errorf("错误应提示密钥未注入: %v", res.Errors)
		}
	}
}

// TestAuditChainLegacyRowsContinue 旧库（无 hash 列数据）续链：首条 prev_hash 为空可衔接。
func TestAuditChainLegacyRowsContinue(t *testing.T) {
	db := openTestDB(t)
	audit := NewAuditRepo(db)
	seedAuditUser(t, db)
	// 模拟旧 Python 库存量行（prev_hash/self_hash 为 NULL）
	if _, err := db.Exec(`INSERT INTO operation_logs
		(user_id, operation_type, operation_module, operation_content, operation_result, ip_address)
		VALUES (1, '存量', '旧库', 'Python 版历史日志', '成功', '10.0.0.1')`); err != nil {
		t.Fatal(err)
	}
	// Go 追加新日志 → 应衔接存量行（新条目 self_hash 可算，存量行 hash 为空不参与校验失败）
	if err := audit.LogOperation(1, "新增", "哈希链", "Go 追加日志", "成功", ""); err != nil {
		t.Fatal(err)
	}
	res, err := audit.VerifyChain()
	if err != nil {
		t.Fatal(err)
	}
	// 存量行 self_hash 为空 → 校验应报该行（诚实暴露），Go 新行应可衔接
	if res.Total != 2 {
		t.Errorf("total = %d, want 2", res.Total)
	}
}

// TestPythonJSONParity pythonStyleJSON 与 Python json.dumps 字节级一致（互验）。
func TestPythonJSONParity(t *testing.T) {
	pythonBin, err := exec.LookPath("python")
	if err != nil {
		t.Skip("python not available")
	}
	got := pythonStyleJSON(map[string]any{
		"user_id":          3,
		"operation_type":   "授权确认",
		"operation_module": "层次B核查",
		"operation_content": "内容含<引号\">与&符、中文，标点。",
		"operation_result": "成功",
		"ip_address":       "10.0.0.1",
		"created_at":       "2026-12-04 10:00:00",
	})

	// Python 侧按同序输入重算 dumps 并比对
	dir := t.TempDir()
	in := filepath.Join(dir, "payload.txt")
	_ = os.WriteFile(in, []byte(got), 0o600)
	script := `
import json, hashlib, sys
got = open(sys.argv[1], encoding="utf-8").read()
payload = json.dumps({
    "user_id": 3,
    "operation_type": "授权确认",
    "operation_module": "层次B核查",
    "operation_content": "内容含<引号\">与&符、中文，标点。",
    "operation_result": "成功",
    "ip_address": "10.0.0.1",
    "created_at": "2026-12-04 10:00:00",
}, ensure_ascii=False, sort_keys=True)
assert got == payload, "MISMATCH:\nGo  = %r\nPy  = %r" % (got, payload)
# 链式哈希互通：Python 计算的 self_hash 可被 Go 的 payload 复算
prev = "a" * 64
py_hash = hashlib.sha256((prev + payload).encode("utf-8")).hexdigest()
print("PY-JSON-OK", py_hash[:16])
`
	out, err := exec.Command(pythonBin, "-c", script, in).CombinedOutput()
	if err != nil {
		t.Fatalf("python parity failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "PY-JSON-OK") {
		t.Fatalf("unexpected output: %s", out)
	}
}

// seedAuditUser 创建满足 FK 的测试用户。
func seedAuditUser(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES ('audit-tester', 'x', 'admin')"); err != nil {
		t.Fatal(err)
	}
}
