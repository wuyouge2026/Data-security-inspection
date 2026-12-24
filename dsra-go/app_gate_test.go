package main

// app_gate_test.go —— 绑定面门禁架构测试（修复 P1 的护栏）：
// 所有导出的 App 绑定方法必须调用 require* 门禁之一
// （requireReady/requireSvc/requireLogin/requireOperational/requireAdmin）。
// 白名单仅限登录前必须可用或纯诊断的无害方法；新增绑定不在白名单且无门禁时测试失败。

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// gateAllowlist 无门禁白名单（有意为之，逐条注明理由）。
var gateAllowlist = map[string]string{
	"Version":                "版本号（无敏感信息，登录页展示）",
	"SetServices":            "生命周期装配（非前端绑定）",
	"Login":                  "登录本身（requireReady）",
	"OpenFileDialog":         "系统对话框（无业务副作用）",
	"SaveFileDialog":         "系统对话框（无业务副作用）",
	"OpenFile":               "系统打开文件（P3 遗留：cmd 元字符面另单跟踪）",
	"OpenFolder":             "系统打开目录（无业务副作用）",
	"DatabaseStatus":         "诊断状态展示（P3：吞错另单跟踪）",
	"ListEngineSpecs":        "引擎目录（静态清单）",
	"ListDepthEngines":       "引擎目录（静态清单）",
	"ListReportTypes":        "报告类型目录（静态清单）",
	"ListBannerFingerprints": "指纹目录（静态清单）",
	"GetToolPolicy":          "工具策略只读展示",
	"NLPStatus":              "sidecar 状态诊断",
	"CheckCaptureTool":       "抓包工具探测（只读探测）",
	"GetThresholds":          "阈值配置读取（非敏感）",
	"GetLogRetentionDays":    "日志保留天数读取（非敏感）",
	"CancelLayerBScan":       "取消自己发起的扫描",
	"Logout":                 "登出（无会话时为无害 no-op，须登录前可调）",
	"SetLayerBEmitter":       "事件回调注册（非前端绑定）",
}

// gateNames 允许的门禁调用集合。
var gateNames = map[string]bool{
	"requireSvc": true, "requireLogin": true, "requireOperational": true,
	"requireAdmin": true, "requireReady": true,
}

// methodHasGate 遍历函数体，判断是否调用了 a.requireX()。
func methodHasGate(fn *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "a" && gateNames[sel.Sel.Name] {
			found = true
		}
		return true
	})
	return found
}

func TestAppBindingsHaveGates(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "app.go", nil, 0)
	if err != nil {
		t.Fatalf("parse app.go: %v", err)
	}
	have := map[string]bool{}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv == nil || fn.Body == nil {
			continue
		}
		recv, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
		if !ok || recv.X.(*ast.Ident).Name != "App" {
			continue
		}
		name := fn.Name.Name
		have[name] = true
		if !ast.IsExported(name) {
			continue
		}
		if _, allow := gateAllowlist[name]; allow {
			continue
		}
		if !methodHasGate(fn) {
			t.Errorf("绑定方法 %s 未调用任何 require* 门禁（登录前可被任意 JS 调用）；"+
				"若确属登录前可用/纯诊断，请加入 gateAllowlist 并注明理由", name)
		}
	}
	for name := range gateAllowlist {
		if !have[name] {
			t.Errorf("白名单方法 %s 不存在（已改名/删除？），请更新 gateAllowlist", name)
		}
	}
}
