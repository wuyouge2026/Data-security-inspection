// DSRA-Go 主入口（开发方案 P0-S2：Wails v2 桌面壳）。
//
// 交互形态：WebView2 前端 → Wails bindings（App 方法）→ services → repositories → SQLite。
// -version 冒烟路径：不开窗、打印版本即退出，供无人值守验证（CI/现场自检）。
package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	winsys "golang.org/x/sys/windows"
)

//go:embed all:frontend/dist
var assets embed.FS

// ensureSingleInstance 单实例互斥（对齐 Python main.py QSharedMemory 口径）。
//
// Windows 命名互斥体：已有实例持锁时直接退出（带提示）；进程退出由内核释放；
// "--multi" 参数旁路（与 Python 口径一致）。非 Windows 平台降级为不限制
// （交付目标 Windows 10/11 64 位）。
func ensureSingleInstance() {
	if len(os.Args) > 1 && (os.Args[1] == "--multi") {
		return
	}
	if runtime.GOOS != "windows" {
		return
	}
	name, _ := syscall.UTF16PtrFromString("Global\\DSRA-Go-single-instance-key-v1")
	_, err := winsys.CreateMutex(nil, false, name)
	if err != nil && errors.Is(err, winsys.ERROR_ALREADY_EXISTS) {
		fmt.Fprintln(os.Stderr,
			"检测到软件已在运行（单实例互斥）。如需多实例请使用 --multi 参数启动。")
		os.Exit(0)
	}
	// 句柄不 CloseHandle：保持持锁至进程退出（内核自动回收）
}

// Version 语义化版本（开发方案 1.4）。
// 发布构建经 -ldflags "-X main.Version=x.y.z" 注入；默认值仅用于源码运行/调试。
var Version = "2.0.0-dev"

// anchorDataDir 数据目录锚定：把进程 cwd 固定到 data/ 所在目录，消除启动方式差异。
// 解析顺序：① DSRA_DATA_DIR 环境变量（显式指定）→ ② exe 目录或其上级含 data/
// 目录（build/bin 布局 → 仓库根 dsra-go）→ ③ 保持当前 cwd（go run . 开发模式）。
// 仅影响正常启动路径（-version/-selftest/-rulepack 提前返回，不受影响）。
func anchorDataDir() {
	if v := os.Getenv("DSRA_DATA_DIR"); v != "" {
		if info, err := os.Stat(v); err == nil && info.IsDir() {
			_ = os.Chdir(v)
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	exeDir := filepath.Dir(exe)
	for _, dir := range []string{exeDir, filepath.Dir(exeDir)} {
		if info, serr := os.Stat(filepath.Join(dir, "data")); serr == nil && info.IsDir() {
			_ = os.Chdir(dir)
			return
		}
	}
}

func main() {
	// 无人值守冒烟路径：不开窗
	if len(os.Args) > 1 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println("DSRA-Go", Version)
		return
	}
	// 自检模式：真实二进制内运行业务全链路（交付前验证/现场自检）
	if len(os.Args) > 1 && os.Args[1] == "-selftest" {
		os.Exit(runSelfTest())
	}
	// 性能基准模式：真实二进制内跑 110 风险规模耗时表（交付前/现场性能验证）
	if len(os.Args) > 1 && os.Args[1] == "-perf" {
		os.Exit(runPerf())
	}
	// WP9 AC-024：规则包 CLI 制包/校验/状态命令
	if len(os.Args) > 1 && os.Args[1] == "-rulepack" {
		os.Exit(runRulepackCLI(os.Args[2:]))
	}
	// 数据目录锚定：桌面双击/任意 cwd 启动时，data/ 落位一致（用户问询项修复：
	// 从 build\bin 启动时相对路径 data\reports、data\dsra-go.db 被写到 exe 旁，
	// 与 run_go.bat 启动（cwd=仓库根）产生两套数据）。
	anchorDataDir()
	// 诊断模式：WebView2 自动打开 DevTools 并开启远程调试（白屏诊断）。
	// AUD-P3：远程调试端口 9222 允许本机任意进程接管 webview（绕过全部前端门禁
	// 直调绑定）——交付环境须显式设置 DSRA_ALLOW_DEBUGWEB=1 才生效。
	debugweb := len(os.Args) > 1 && os.Args[1] == "-debugweb"
	if debugweb && os.Getenv("DSRA_ALLOW_DEBUGWEB") != "1" {
		fmt.Fprintln(os.Stderr, "[拒绝] -debugweb 需同时设置环境变量 DSRA_ALLOW_DEBUGWEB=1（远程调试端口可被本机进程接管）")
		debugweb = false
	}
	if debugweb {
		os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
			"--remote-debugging-port=9222")
	}
	debugOptions := options.Debug{}
	if debugweb {
		debugOptions.OpenInspectorOnStartup = true
	}

	app := &App{}
	ensureSingleInstance()
	err := wails.Run(&options.App{
		Title:     "单机版数据安全风险评估软件",
		Width:     1280,
		Height:    800,
		MinWidth:  1024,
		MinHeight: 700,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		Debug: debugOptions,
		OnStartup:  app.startup,
		OnShutdown: func(ctx context.Context) { app.destroy() },
		Bind:       []interface{}{app},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "启动失败:", err)
		os.Exit(1)
	}
}
