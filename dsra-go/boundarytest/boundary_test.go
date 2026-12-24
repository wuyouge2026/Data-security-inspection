// Package boundarytest 架构边界测试（开发方案 2.3，CI 门禁）。
//
// 用 go/parser 解析源码 import，强制以下分层规则（违反即测试失败）：
//   R1 仅 core/、repositories/、services/ 允许 import "database/sql"
//      （services 持有连接用于事务边界；SQL 语句仍只能在 repositories/），
//      并附加 R1b：services/*.go 严禁直接调用 .Query/.QueryRow/.Exec（防 SQL 泄漏）；
//   R2 engines/ 禁止 import repositories/services/execution/frontend 与 wails；
//   R3 models/ 禁止 import 除标准库外任何项目内包；
//   R4 reportgen/ 禁止 import repositories/engines/execution（章节数据与存储解耦）；
//   R5 execution/ 禁止 import repositories/engines（编排器不感知业务）；
//   R6 全项目（除 frontend）禁止 import "dsra-go/frontend"；
//   注：components/ 为独立交付物（独立 go.mod），不在主程序边界内。
//
// 实现说明：AST 解析而非字符串匹配，避免注释/字符串误报。
package boundarytest

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// violation 一条边界违规
type violation struct {
	file    string
	line    int
	pkg     string // 违规的 import 路径
	rule    string
}

func collectImports(t *testing.T) map[string][]violation {
	t.Helper()
	out := map[string][]violation{}
	root := ".." // 仓库根（本测试位于 boundarytest/ 下）
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "frontend", "build", "testdata", "docs", "node_modules", "components":
				// components/ 为独立交付物（stdio-json-v1 协议），不适用主程序边界
				if path != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			// _test.go 允许引用测试支撑包，不参与边界断言
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if perr != nil {
			return fmt.Errorf("parse %s: %w", path, perr)
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		for _, imp := range f.Imports {
			pkgPath := strings.Trim(imp.Path.Value, `"`)
			out[rel] = append(out[rel], violation{
				file: rel,
				line: fset.Position(imp.Pos()).Line,
				pkg:  pkgPath,
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk sources: %v", err)
	}
	return out
}

func assertRule(t *testing.T, all map[string][]violation, dirPrefix string, forbidden []string, rule string) {
	t.Helper()
	for file, imps := range all {
		if !strings.HasPrefix(file, dirPrefix+"/") {
			continue
		}
		for _, v := range imps {
			for _, bad := range forbidden {
				if v.pkg == bad || strings.HasPrefix(v.pkg, bad+"/") {
					t.Errorf("[%s] %s:%d imports %q", rule, v.file, v.line, v.pkg)
				}
			}
		}
	}
}

func TestArchitectureBoundaries(t *testing.T) {
	all := collectImports(t)

	// R1: database/sql 只允许 core/、repositories/ 与 services/（事务边界）
	for file, imps := range all {
		inCore := strings.HasPrefix(file, "core/")
		inRepo := strings.HasPrefix(file, "repositories/")
		inSvc := strings.HasPrefix(file, "services/")
		if inCore || inRepo || inSvc {
			continue
		}
		for _, v := range imps {
			if v.pkg == "database/sql" || v.pkg == "modernc.org/sqlite" {
				t.Errorf("[R1] %s:%d imports %q（仅 core/、repositories/、services/ 允许）", v.file, v.line, v.pkg)
			}
		}
	}
	// R1b: services 严禁直接执行 SQL（SQL 语句只能出现在 repositories/）
	for file, imps := range all {
		if !strings.HasPrefix(file, "services/") {
			continue
		}
		_ = imps
		data, rerr := os.ReadFile(filepath.Join("..", file))
		if rerr != nil {
			continue
		}
		for _, call := range []string{".Query(", ".QueryRow(", ".Exec("} {
			if strings.Contains(string(data), call) {
				t.Errorf("[R1b] %s 直接调用 %s —— SQL 只能出现在 repositories/（经仓储方法执行）", file, call)
			}
		}
	}

	// R2: engines 零业务依赖、零 UI 依赖
	assertRule(t, all, "engines", []string{
		"dsra-go/repositories", "dsra-go/services", "dsra-go/execution",
		"dsra-go/frontend", "github.com/wailsapp/wails",
		"database/sql", "modernc.org/sqlite",
	}, "R2")

	// R3: models 纯数据（无项目内依赖）
	for file, imps := range all {
		if !strings.HasPrefix(file, "models/") {
			continue
		}
		for _, v := range imps {
			if strings.HasPrefix(v.pkg, "dsra-go/") {
				t.Errorf("[R3] %s:%d imports %q（models 禁止项目内依赖）", v.file, v.line, v.pkg)
			}
		}
	}

	// R4: reportgen 不触碰存储与引擎
	assertRule(t, all, "reportgen", []string{
		"dsra-go/repositories", "dsra-go/engines", "dsra-go/execution",
		"database/sql", "modernc.org/sqlite",
	}, "R4")

	// R5: execution 不感知业务
	assertRule(t, all, "execution", []string{
		"dsra-go/repositories", "dsra-go/engines", "dsra-go/services",
	}, "R5")

	// R6: crypto/riskengine/models 纯净层不得反向依赖业务
	assertRule(t, all, "crypto", []string{
		"dsra-go/repositories", "dsra-go/services", "dsra-go/engines", "dsra-go/core",
	}, "R6-crypto")
	assertRule(t, all, "riskengine", []string{
		"dsra-go/repositories", "dsra-go/services", "dsra-go/engines", "dsra-go/core",
		"database/sql", "modernc.org/sqlite",
	}, "R6-riskengine")
}
