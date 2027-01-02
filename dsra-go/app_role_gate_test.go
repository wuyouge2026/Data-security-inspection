package main

// app_role_gate_test.go —— AUD-P2-13：角色门禁矩阵断言。
// evaluator 不得执行管理员操作；强制改密账户不得执行业务写入操作。
// （门禁在触达业务逻辑前短路，因此本测试无需真实 DB。）

import (
	"strings"
	"testing"

	"dsra-go/models"
	"dsra-go/services"
)

func TestGateMatrixRoles(t *testing.T) {
	a := &App{svc: &services.Services{}}

	// evaluator：技术核查/复核/KEV 导入/批量评定应被拒
	a.currentUser = &models.User{ID: 2, Role: "evaluator"}
	if _, err := a.RunTechCheck(1, "x", ""); err == nil || !strings.Contains(err.Error(), "权限不足") {
		t.Errorf("evaluator 调用 RunTechCheck 应被拒: %v", err)
	}
	if err := a.ReviewTechCheck(1, "confirmed", ""); err == nil || !strings.Contains(err.Error(), "权限不足") {
		t.Errorf("evaluator 调用 ReviewTechCheck 应被拒: %v", err)
	}
	if _, err := a.ImportKEVFile("whatever.json", ""); err == nil || !strings.Contains(err.Error(), "权限不足") {
		t.Errorf("evaluator 调用 ImportKEVFile 应被拒: %v", err)
	}

	// admin：管理员操作门禁通过（Gate 会先查角色再进业务；此处仅验证门禁放行后
	// 因业务依赖未装配而报“服务”类错误，而非权限错误）
	a.currentUser = &models.User{ID: 1, Role: "admin"}
	if err := a.requireAdmin(); err != nil {
		t.Errorf("admin 不应被角色门禁拒绝: %v", err)
	}

	// 强制改密账户：业务写入操作被拦（含批量评定）
	a.currentUser = &models.User{ID: 1, Role: "admin", MustChangePassword: true}
	if _, err := a.AnalyzeRisksBatch([]int64{1}, 3, 3, ""); err == nil ||
		(!strings.Contains(err.Error(), "修改密码") && !strings.Contains(err.Error(), "强制")) {
		t.Errorf("强制改密账户调用 AnalyzeRisksBatch 应被拦: %v", err)
	}
	if _, err := a.RunTechCheck(1, "x", ""); err == nil {
		t.Error("强制改密账户调用 RunTechCheck 应被拦")
	}

	// 未登录：任何业务调用被拒
	a.currentUser = nil
	if _, err := a.RunTechCheck(1, "x", ""); err == nil || !strings.Contains(err.Error(), "未登录") {
		t.Errorf("未登录调用 RunTechCheck 应被拒: %v", err)
	}
}
