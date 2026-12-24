package repositories

import (
	"errors"
	"path/filepath"
	"testing"

	"dsra-go/core"
	"dsra-go/models"
)

// TestUserAuthLifecycle 用户全生命周期：默认管理员 → 登录 → 改密 → 新哈希仍可登录。
func TestUserAuthLifecycle(t *testing.T) {
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令（审计修复 #4 后默认随机）
	db := openTestDB(t)
	users := NewUserRepo(db)

	if err := users.EnsureDefaultAdmin(); err != nil {
		t.Fatalf("ensure default admin: %v", err)
	}
	// 幂等
	if err := users.EnsureDefaultAdmin(); err != nil {
		t.Fatalf("ensure twice: %v", err)
	}

	u, err := users.Authenticate("admin", "admin123")
	if err != nil {
		t.Fatalf("authenticate default admin: %v", err)
	}
	if u.Role != "admin" {
		t.Errorf("role = %q, want admin", u.Role)
	}

	if err := users.TouchLastLogin(u.ID); err != nil {
		t.Fatalf("touch last login: %v", err)
	}

	// 错误口令
	if _, err := users.Authenticate("admin", "wrong"); err == nil {
		t.Error("wrong password should fail")
	}

	// 改密：旧口令错误应拒绝
	if err := users.UpdatePassword(u.ID, "bad-old", "NewPass@2026"); err == nil {
		t.Error("update with wrong old password should fail")
	}
	if err := users.UpdatePassword(u.ID, "admin123", "NewPass@2026"); err != nil {
		t.Fatalf("update password: %v", err)
	}
	if _, err := users.Authenticate("admin", "NewPass@2026"); err != nil {
		t.Fatalf("login with new password: %v", err)
	}

	// 不存在的用户
	if _, err := users.GetByUsername("ghost"); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("ghost user error = %v, want ErrUserNotFound", err)
	}
}

// TestProjectCRUD 项目增删查（对齐 Python 查询语义：ListActive 过滤 deleted）。
func TestProjectCRUD(t *testing.T) {
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令
	db := openTestDB(t)
	users := NewUserRepo(db)
	projects := NewProjectRepo(db)

	_ = users.EnsureDefaultAdmin()
	admin, _ := users.GetByUsername("admin")

	id, err := projects.Create("P0测试项目", "测试单位", admin.ID)
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	p, err := projects.GetByID(id)
	if err != nil {
		t.Fatalf("get project: %v", err)
	}
	if p.Name != "P0测试项目" || p.Status != "draft" {
		t.Errorf("project = %s/%s", p.Name, p.Status)
	}

	list, err := projects.ListActive()
	if err != nil || len(list) != 1 {
		t.Fatalf("list active = %d (err=%v), want 1", len(list), err)
	}

	if err := projects.SoftDelete(id); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	if _, err := projects.GetByID(id); err != nil {
		t.Fatalf("get deleted: %v", err)
	}
	list2, _ := projects.ListActive()
	if len(list2) != 0 {
		t.Errorf("list after delete = %d, want 0", len(list2))
	}
}

// TestInterviewItemsImport 从真实题库 JSON 导入评估项并按 item_code 保存结果。
func TestInterviewItemsImport(t *testing.T) {
	t.Setenv("DSRA_INITIAL_ADMIN_PASSWORD", "admin123") // 测试固定初始口令
	db, err := core.MustOpen(filepath.Join(t.TempDir(), "it.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }() // 必须关闭：否则 TempDir 清理会因文件句柄未释放而失败
	// 先建项目与用户（interview_results 存在外键约束）
	users := NewUserRepo(db)
	if err := users.EnsureDefaultAdmin(); err != nil {
		t.Fatal(err)
	}
	admin, _ := users.GetByUsername("admin")
	projects := NewProjectRepo(db)
	projectID, err := projects.Create("访谈导入测试项目", "测试单位", admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	repo := NewInterviewRepo(db)

	n, err := repo.ImportItemsJSON("../testdata/golden/interview_items.json")
	if err != nil {
		t.Fatalf("import items: %v", err)
	}
	if n < 169 {
		t.Errorf("imported items = %d, want >= 169 (题库全量)", n)
	}
	// 幂等重导
	n2, err := repo.ImportItemsJSON("../testdata/golden/interview_items.json")
	if err != nil || n2 != n {
		t.Errorf("re-import = %d (err=%v), want %d", n2, err, n)
	}

	items, err := repo.ListItems("1. 数据安全管理")
	if err != nil || len(items) == 0 {
		t.Fatalf("list items by category = %d (err=%v)", len(items), err)
	}

	// 按 item_code 保存结果（UPSERT；事务内 tx 句柄查询路径由本用例覆盖）
	if err := repo.SaveResultsBatch(projectID, []models.InterviewResult{{
		ItemCode: "1-1-1-001", Result: "部分符合", Notes: "制度已建未落地",
	}}); err != nil {
		t.Fatalf("save result: %v", err)
	}
	// 更新路径（同 item_code 二次保存 → UPSERT 更新而非新插）
	if err := repo.SaveResultsBatch(projectID, []models.InterviewResult{{
		ItemCode: "1-1-1-001", Result: "符合", Notes: "复核后确认",
	}}); err != nil {
		t.Fatalf("save result update: %v", err)
	}
	results, err := repo.ListResults(projectID)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Result != "符合" {
		t.Fatalf("results = %+v, want 1 row updated to 符合", results)
	}
}
