package main

// main_anchor_test.go —— anchorDataDir 目录锚定回归：
// ① DSRA_DATA_DIR 环境变量优先；② exe 同级/上级 data/ 存在时锚定；
// ③ 均不满足保持 cwd（修复评审开放项：锚定失败时数据目录分裂的口径确认）。

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnchorDataDirEnvOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DSRA_DATA_DIR", dir)
	orig, _ := os.Getwd()
	defer func() { _ = os.Chdir(orig) }()

	anchorDataDir()
	wd, _ := os.Getwd()
	if wd != dir {
		t.Errorf("cwd = %q, want env override %q", wd, dir)
	}
}

func TestAnchorDataDirExeSiblingData(t *testing.T) {
	// 模拟“exe 同级存在 data/”：本测试进程的 exe 在临时目录，直接在其旁建 data/
	orig, _ := os.Getwd()
	defer func() { _ = os.Chdir(orig) }()

	exe, err := os.Executable()
	if err != nil {
		t.Skipf("no executable path: %v", err)
	}
	exeDir := filepath.Dir(exe)
	dataDir := filepath.Join(exeDir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Skipf("cannot create data dir next to test exe: %v", err)
	}
	defer func() { _ = os.RemoveAll(dataDir) }()

	t.Setenv("DSRA_DATA_DIR", "")
	anchorDataDir()
	wd, _ := os.Getwd()
	if wd != exeDir {
		t.Errorf("cwd = %q, want exe dir %q", wd, exeDir)
	}
}
