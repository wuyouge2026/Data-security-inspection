package repositories

// audit_anchor_test.go —— 回归：审计链外置锚点必须能检出「整链重算伪造」。
// 单文件整链重算（改内容 + 连带重算 prev_hash/self_hash）在仅依赖库内哈希时
// 校验通过；外置锚点记录最新 self_hash，整链重写后与锚点不符即被检出。

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditAnchorDetectsFullChainRewrite(t *testing.T) {
	db := openTestDB(t)
	dir := t.TempDir()
	anchorPath := filepath.Join(dir, "audit_anchor")
	audit := NewAuditRepo(db)
	audit.SetAnchorPath(anchorPath)
	seedAuditUser(t, db)

	for i := 0; i < 3; i++ {
		if err := audit.LogOperation(1, "测试操作", "哈希链", "内容", "成功", "127.0.0.1"); err != nil {
			t.Fatalf("log %d: %v", i, err)
		}
	}
	if res := mustVerify(t, audit); !res.OK {
		t.Fatalf("baseline chain should be OK: %+v", res)
	}

	// 模拟能改库的攻击者：改 id=2 内容并连带重算全链（链自身完全一致）
	rows, err := db.Query(`SELECT id, COALESCE(user_id,0), COALESCE(operation_type,''),
		COALESCE(operation_module,''), COALESCE(operation_content,''),
		COALESCE(operation_result,''), COALESCE(ip_address,''), COALESCE(created_at,'')
		FROM operation_logs ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	type rowT struct {
		id                                             int64
		userID                                         int64
		opType, module, content, result, ip, createdAt string
	}
	var rs []rowT
	for rows.Next() {
		var r rowT
		if err := rows.Scan(&r.id, &r.userID, &r.opType, &r.module, &r.content, &r.result, &r.ip, &r.createdAt); err != nil {
			t.Fatal(err)
		}
		rs = append(rs, r)
	}
	rows.Close()

	prev := ""
	for _, r := range rs {
		content := r.content
		if r.id == 2 {
			content = "被篡改"
		}
		payload := pythonStyleJSON(map[string]any{
			"user_id": r.userID, "operation_type": r.opType, "operation_module": r.module,
			"operation_content": content, "operation_result": r.result,
			"ip_address": r.ip, "created_at": r.createdAt,
		})
		sum := sha256.Sum256([]byte(prev + payload))
		self := fmt.Sprintf("%x", sum)
		if _, err := db.Exec(`UPDATE operation_logs SET operation_content=?, prev_hash=?, self_hash=? WHERE id=?`,
			content, prev, self, r.id); err != nil {
			t.Fatal(err)
		}
		prev = self
	}

	// 整链重算后链自身"一致"，但外置锚点不一致 → 必须检出
	res2 := mustVerify(t, audit)
	for _, e := range res2.Errors {
		if strings.Contains(e, "外置锚点") {
			return // 检出生效
		}
	}
	t.Fatalf("rewritten chain must be flagged by external anchor: OK=%v errors=%+v", res2.OK, res2.Errors)
}

func mustVerify(t *testing.T, r *AuditRepo) *AuditChainVerifyResult {
	t.Helper()
	res, err := r.VerifyChain()
	if err != nil {
		t.Fatal(err)
	}
	return res
}

var _ = sql.ErrNoRows // 保持 import（测试断言未直接使用）
