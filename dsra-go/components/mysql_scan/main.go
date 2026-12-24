// mysql_scan —— 可选组件：MySQL 直连检测（弱口令/账号基线，真实登录验证）。
//
// 独立模块（自带 go.mod，依赖 go-sql-driver/mysql 纯 Go 驱动），
// 主程序二进制不携带数据库驱动；由交付脚本按需构建：
//
//	cd components/mysql_scan && go build -o mysql_scan.exe .
//
// 协议（stdio-json-v1）：
// 请求 {"op":"weak_password_check","host":"...","port":3306,"accounts":[{"user":"root","password":"123456"}],"timeout_ms":3000}
// 响应 {"ok":true,"results":[{"user":"root","password":"123456","connected":true,"version":"8.0.33"}],"diagnostic":""}
//
// 非破坏性约束：仅执行连接与只读查询（SELECT VERSION()），不做任何写操作。
// Oracle/DB2 依赖 cgo/CLI 客户端，不在此组件范围（交付降级矩阵见开发方案 F3）。
package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

type account struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

type request struct {
	Op       string    `json:"op"`
	Host     string    `json:"host"`
	Port     int       `json:"port"`
	Accounts []account `json:"accounts"`
	TimeoutMS int      `json:"timeout_ms"`
}

type accountResult struct {
	User      string `json:"user"`
	Password  string `json:"password"`
	Connected bool   `json:"connected"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
}

type response struct {
	OK         bool            `json:"ok"`
	Error      string          `json:"error,omitempty"`
	Version    string          `json:"version"`
	Results    []accountResult `json:"results"`
	Diagnostic string          `json:"diagnostic,omitempty"`
	Databases  []string        `json:"databases,omitempty"`          // WP4 枚举
	Tables     []dbTable       `json:"tables,omitempty"`             // WP4 枚举
}

type dbTable struct {
	Database string `json:"database"`
	Table    string `json:"table"`
	Columns  []columnInfo `json:"columns,omitempty"`
}

type columnInfo struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

func main() {
	var req request
	in := json.NewDecoder(os.Stdin)
	if err := in.Decode(&req); err != nil {
		emit(response{OK: false, Error: "request parse: " + err.Error()})
		os.Exit(1)
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	resp := response{OK: true}
	switch req.Op {
	case "weak_password_check":
		for _, a := range req.Accounts {
			r := accountResult{User: a.User, Password: maskPassword(a.Password)}
			dsn := fmt.Sprintf("%s:%s@tcp(%s:%d)/?timeout=%s&readTimeout=%s",
				a.User, a.Password, req.Host, req.Port, timeout, timeout)
			db, err := sql.Open("mysql", dsn)
			if err != nil {
				r.Error = err.Error()
				resp.Results = append(resp.Results, r)
				continue
			}
			var version string
			err = db.QueryRow("SELECT VERSION()").Scan(&version)
			if err != nil {
				r.Error = err.Error()
			} else {
				r.Connected = true
				r.Version = version
			}
			_ = db.Close()
			resp.Results = append(resp.Results, r)
		}
	case "mysql_enumerate":
		// WP4 数据源自动枚举：库/表/列（information_schema 只读查询，非破坏性）
		a := account{}
		if len(req.Accounts) > 0 {
			a = req.Accounts[0]
		}
		dsn := fmt.Sprintf("%s:%s@tcp(%s:%d)/?timeout=%s&readTimeout=%s",
			a.User, a.Password, req.Host, req.Port, timeout, timeout)
		db, err := sql.Open("mysql", dsn)
		if err != nil {
			resp.OK = false
			resp.Error = err.Error()
			break
		}
		defer db.Close()
		dbs := []string{}
		drows, derr := db.Query("SHOW DATABASES")
		if derr != nil {
			resp.OK = false
			resp.Error = derr.Error()
			break
		}
		for drows.Next() {
			var d string
			if drows.Scan(&d) == nil && !isSystemSchema(d) {
				dbs = append(dbs, d)
			}
		}
		drows.Close()
		resp.Databases = dbs
		resp.Tables = []dbTable{}
		for _, d := range dbs {
			trows, terr := db.Query(
				"SELECT TABLE_SCHEMA, TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?", d)
			if terr != nil {
				continue
			}
			type tk struct{ sch, tbl string }
			var tks []tk
			for trows.Next() {
				var sch, tbl string
				if trows.Scan(&sch, &tbl) == nil {
					tks = append(tks, tk{sch, tbl})
				}
			}
			trows.Close()
			for _, k := range tks {
				crows, cerr := db.Query(
					"SELECT COLUMN_NAME, DATA_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=? AND TABLE_NAME=? ORDER BY ORDINAL_POSITION",
					k.sch, k.tbl)
				cols := []columnInfo{}
				if cerr == nil {
					for crows.Next() {
						var cn, ct string
						if crows.Scan(&cn, &ct) == nil {
							cols = append(cols, columnInfo{Name: cn, Type: ct})
						}
					}
					crows.Close()
				}
				resp.Tables = append(resp.Tables, dbTable{Database: k.sch, Table: k.tbl, Columns: cols})
			}
		}
	case "ping":
		// 组件连通性自检
	default:
		resp.OK = false
		resp.Error = "unknown op: " + req.Op
	}
	emit(resp)
}

func isSystemSchema(d string) bool {
	switch strings.ToLower(d) {
	case "information_schema", "performance_schema", "mysql", "sys":
		return true
	}
	return false
}

func maskPassword(p string) string {
	if len(p) <= 4 {
		return strings.Repeat("*", len(p))
	}
	return p[:2] + strings.Repeat("*", len(p)-4) + p[len(p)-2:]
}

func emit(r response) {
	out, _ := json.Marshal(r)
	fmt.Println(string(out))
}
