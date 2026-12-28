package services

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dsra-go/core"
	"dsra-go/repositories"
)

// goldenBundle 模拟工具箱输出的证据交换 JSON（契约样例，DSRA-FEAS-2026-001 附录 B）。
const goldenBundle = `{
  "schema_version": "1.0",
  "producer": { "product": "dsct-toolbox", "version": "1.0.0", "rule_pack_version": "rp-2026.11" },
  "generated_at": "2026-11-09T10:00:00+08:00",
  "authorization": { "scope_ref": "委托书 2026-041", "confirmed_by": "检查员乙" },
  "assets": [
    { "ip": "192.168.1.10", "services": [{"port": 3306, "type": "mysql"}] },
    { "ip": "192.168.1.25", "services": [{"port": 6379, "type": "redis"}] }
  ],
  "findings": [
    { "finding_id": "F-001", "category": "weak_password", "rule_id": "ACC-MYSQL-EMPTY-PWD",
      "item_code": "3-2-1-001", "verdict": "fail", "severity_hint": "high",
      "evidence_summary": "发现 2 个空口令账号", "raw_ref": "enc://toolbox/f1" },
    { "finding_id": "F-002", "category": "sensitive_storage", "rule_id": "SENS-IDCARD",
      "item_code": "3-4-1-003", "verdict": "partial", "severity_hint": "medium",
      "evidence_summary": "发现 5 处明文身份证号" },
    { "finding_id": "F-003", "category": "config_baseline", "rule_id": "MYSQL-LOG-BIN",
      "item_code": "3-2-3-001", "verdict": "pass", "evidence_summary": "log_bin 已启用" },
    { "finding_id": "F-004", "category": "asset", "rule_id": "ASSET-DB-PORT",
      "verdict": "not_found", "evidence_summary": "未发现非授权数据库端口" },
    { "finding_id": "F-005", "category": "tls", "rule_id": "TLS-PROTOCOL",
      "item_code": "3-6-1-002", "verdict": "error", "evidence_summary": "握手记录解析失败，转人工" },
    { "finding_id": "F-006", "category": "vulnerability", "rule_id": "BAD",
      "verdict": "bogus_verdict", "evidence_summary": "应被跳过" }
  ]
}`

// TestEvidenceImportF1 F1 融合阶段一全链路：导入→草稿→复核→风险溯源→资产台账→加密留存。
func TestEvidenceImportF1(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DSRA_RULES_DIR", "../../rules")
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令（审计修复 #4 后默认随机）
	db, err := core.MustOpen(filepath.Join(dir, "f1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	svc := New(db)
	svc.System.SetDBPath(filepath.Join(dir, "f1.db"))
	svc.EvidenceImports.SetDBPath(filepath.Join(dir, "f1.db"))
	if err := svc.Bootstrap(dir); err != nil {
		t.Fatal(err)
	}
	admin, err := svc.Auth.Login("admin", "admin123", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	pid, err := svc.Projects.Create(admin.ID, "证据导入测试项目", "测试单位", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// ---- 迁移确认：新增两表 ----
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table'
		AND name IN ('evidence_imports','evidence_findings')`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("evidence tables = %d (err=%v), want 2", n, err)
	}

	// ---- 写入证据 JSON 并导入 ----
	bundlePath := filepath.Join(dir, "evidence_bundle.json")
	if err := os.WriteFile(bundlePath, []byte(goldenBundle), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := svc.EvidenceImports.ImportFile(admin.ID, pid, bundlePath, "127.0.0.1")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if res.Findings != 5 || res.Assets != 2 || res.Skipped != 1 {
		t.Errorf("import result = %+v, want findings=5 assets=2 skipped=1", res)
	}
	// 加密留存（DSRA-ENC2 认证加密魔术头；新写入一律 v2，篡改即解密失败）
	raw, err := os.ReadFile(res.RawFile)
	if err != nil || !strings.HasPrefix(string(raw), "DSRA-ENC2:") {
		t.Errorf("raw bundle not DSRA-ENC2 encrypted: %v", err)
	}

	// ---- 草稿列表（5 条 pending）----
	pending, err := svc.EvidenceImports.ListFindings(pid, res.ImportID, "pending")
	if err != nil || len(pending) != 5 {
		t.Fatalf("pending findings = %d (err=%v), want 5", len(pending), err)
	}

	// ---- 确认 fail → 生成风险（维度映射 + 溯源锚点）----
	var failFinding repositories.FindingRow
	for _, f := range pending {
		if f.Verdict == "fail" {
			failFinding = f
			break
		}
	}
	risk, err := svc.EvidenceImports.ReviewFinding(admin.ID, failFinding.ID, "confirmed", "127.0.0.1")
	if err != nil {
		t.Fatalf("confirm fail finding: %v", err)
	}
	if risk == nil {
		t.Fatal("confirmed fail finding should create a risk")
	}
	if risk.RiskDimension != "数据安全技术" || risk.RiskCategory != "ACC-MYSQL-EMPTY-PWD" {
		t.Errorf("risk = %+v", risk)
	}
	if !strings.Contains(risk.RiskSource, "证据导入") {
		t.Errorf("risk source missing evidence anchor: %q", risk.RiskSource)
	}
	linked, _ := svc.EvidenceImports.ListFindings(pid, res.ImportID, "confirmed")
	if len(linked) != 1 || linked[0].RiskID == 0 {
		t.Errorf("finding risk link missing: %+v", linked)
	}
	// 溯源闭环：风险记录可经 item_code 关联访谈题项（题库含 3-2-1-001）
	var itemExists int
	_ = db.QueryRow("SELECT COUNT(*) FROM interview_items WHERE item_code = ?",
		failFinding.ItemCode).Scan(&itemExists)
	if itemExists != 1 {
		t.Errorf("item_code %s not traceable to interview items", failFinding.ItemCode)
	}

	// ---- 确认 pass → 不生成风险（核对无风险）----
	var passFinding repositories.FindingRow
	for _, f := range pending {
		if f.Verdict == "pass" {
			passFinding = f
			break
		}
	}
	risk2, err := svc.EvidenceImports.ReviewFinding(admin.ID, passFinding.ID, "confirmed", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if risk2 != nil {
		t.Error("confirmed pass finding should NOT create a risk")
	}

	// ---- 驳回 partial → 不生成风险 ----
	var partialFinding repositories.FindingRow
	for _, f := range pending {
		if f.Verdict == "partial" {
			partialFinding = f
			break
		}
	}
	if _, err := svc.EvidenceImports.ReviewFinding(admin.ID, partialFinding.ID, "rejected", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// ---- 重复复核拒绝 ----
	if _, err := svc.EvidenceImports.ReviewFinding(admin.ID, failFinding.ID, "rejected", "127.0.0.1"); err == nil {
		t.Error("double review should fail")
	}

	// ---- 资产填充数据资产台账 ----
	nAssets, err := svc.EvidenceImports.ImportAssets(admin.ID, res.ImportID, "127.0.0.1")
	if err != nil {
		t.Fatalf("import assets: %v", err)
	}
	if nAssets != 2 {
		t.Errorf("assets imported = %d, want 2", nAssets)
	}
	var assetRows int
	_ = db.QueryRow(`SELECT COUNT(*) FROM data_asset_structured
		WHERE project_id = ? AND field_description LIKE '%工具箱检测资产%'`, pid).Scan(&assetRows)
	if assetRows != 2 {
		t.Errorf("data asset rows = %d, want 2", assetRows)
	}

	// ---- Schema 版本拒绝 ----
	badPath := filepath.Join(dir, "bad_bundle.json")
	if err := os.WriteFile(badPath,
		[]byte(strings.Replace(goldenBundle, `"schema_version": "1.0"`, `"schema_version": "2.0"`, 1)),
		0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EvidenceImports.ImportFile(admin.ID, pid, badPath, "127.0.0.1"); err == nil {
		t.Error("schema_version 2.0 should be rejected")
	}
}
