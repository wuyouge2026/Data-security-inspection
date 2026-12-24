package services

// thresholds_test.go —— 回归：系统设置的风险等级阈值必须实际接入乘积法评定。
// 修复前 AssessRisk 恒用默认阈值 15/6，SetThresholds 后评定结果不变。

import (
	"testing"

	"dsra-go/models"
)

func TestThresholdsAffectProductLevels(t *testing.T) {
	svc := newBundleTestServices(t)
	if err := svc.Bootstrap(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "阈值回归项目")
	rid, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全管理", RiskCategory: "策略",
		RiskDescription: "阈值回归风险", RiskSource: "访谈",
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	// 默认阈值 15/6：5×3=15 ≥ 15 → high
	out, err := svc.Risks.Analyze(admin.ID, rid, 5, 3, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if out.Level != "high" {
		t.Fatalf("default thresholds: level = %q, want high (score %d)", out.Level, out.Score)
	}

	// 调整阈值 25/20：5×3=15 → low
	if err := svc.System.SetThresholds(admin.ID, 25, 20, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	out, err = svc.Risks.Analyze(admin.ID, rid, 5, 3, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if out.Level != "low" {
		t.Fatalf("configured 25/20: level = %q, want low (score %d)", out.Level, out.Score)
	}
	// 调整阈值 16/12：5×3=15 → medium（≥12 且 <16）；可能性域为 1-3，最高分 15
	if err := svc.System.SetThresholds(admin.ID, 16, 12, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	out, err = svc.Risks.Analyze(admin.ID, rid, 5, 3, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if out.Level != "medium" {
		t.Fatalf("configured 16/12: level = %q, want medium (score %d)", out.Level, out.Score)
	}

	// 整改复算路径（ReassessmentService）同样受配置阈值约束：重算 5×3 → medium（16/12）
	if _, err := svc.Reassess.RecomputeAndSnapshot(admin.ID, pid, "127.0.0.1"); err != nil {
		t.Fatalf("recompute: %v", err)
	}
	a, err := svc.Risks.repo.GetAnalysis(rid)
	if err != nil {
		t.Fatal(err)
	}
	if a.RiskLevel != "medium" {
		t.Fatalf("recomputed level = %q, want medium (configured 16/12)", a.RiskLevel)
	}
}

// TestAnalyzeRejectsOutOfRange 回归：单条 Analyze 必须与批量同口径校验，
// 越界值原样入库曾导致报告危害/可能性名称 map 越界返回空串。
func TestAnalyzeRejectsOutOfRange(t *testing.T) {
	svc := newBundleTestServices(t)
	if err := svc.Bootstrap(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "越界校验项目")
	rid, err := svc.Risks.Identify(admin.ID, &models.Risk{
		ProjectID: pid, RiskDimension: "数据安全管理", RiskCategory: "策略",
		RiskDescription: "越界校验风险", RiskSource: "访谈",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][2]int{{0, 3}, {6, 3}, {3, 0}, {3, 4}} {
		if _, err := svc.Risks.Analyze(admin.ID, rid, bad[0], bad[1], "127.0.0.1"); err == nil {
			t.Errorf("hazard=%d likelihood=%d should be rejected", bad[0], bad[1])
		}
	}
	// 合法边界值仍可分析
	if _, err := svc.Risks.Analyze(admin.ID, rid, 1, 1, "127.0.0.1"); err != nil {
		t.Errorf("valid 1x1 rejected: %v", err)
	}
	if _, err := svc.Risks.Analyze(admin.ID, rid, 5, 3, "127.0.0.1"); err != nil {
		t.Errorf("valid 5x3 rejected: %v", err)
	}
}
