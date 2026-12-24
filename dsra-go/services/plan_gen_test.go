package services

// plan_gen_test.go —— 评估方案生成路径修复回归（目录语义 + 文件名拼接）。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dsra-go/models"
)

func modelsProjectForPlan(pid int64, name, org string) models.Project {
	return models.Project{ID: pid, Name: name, Organization: org,
		AssessmentType: "自评估", AssessmentStartDate: "2026-01-01",
		AssessmentEndDate: "2026-12-31"}
}

func TestGeneratePlanCreatesFileInDir(t *testing.T) {
	svc := newBundleTestServices(t)
	admin := loginAdmin(t, svc)
	pid := mustCreateProject(t, svc, admin.ID, "评估方案项目")
	planModel := modelsProjectForPlan(pid, "评估方案项目", "测试单位有限公司")
	svc.Projects.UpdateBasicInfo(admin.ID, &planModel, "")

	outDir := filepath.Join(t.TempDir(), "reports")
	path, err := svc.Plan.GeneratePlan(admin.ID, pid, outDir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// 断言 1：outDir 仍是目录（不是被写成文件）
	info, err := os.Stat(outDir)
	if err != nil || !info.IsDir() {
		t.Fatalf("outDir is not a directory: %v", err)
	}
	// 断言 2：生成的文件存在且为 docx（PK 魔数）
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, ".docx") {
		t.Errorf("path = %q, want .docx", path)
	}
	raw := readFileString(t, path)
	if len(raw) < 2 || raw[:2] != "PK" {
		t.Errorf("not a docx (zip) file")
	}
	// 断言 3：文件名含项目名与"评估方案"
	if !strings.Contains(filepath.Base(path), "评估方案") ||
		!strings.Contains(filepath.Base(path), "评估方案项目") {
		t.Errorf("filename = %q", filepath.Base(path))
	}
	_ = st
}
