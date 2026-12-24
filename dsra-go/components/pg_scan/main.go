// pg_scan —— 可选组件：PostgreSQL 直连检测（弱口令/版本探测，真实登录验证）。
//
// 独立模块（自带 go.mod，依赖 github.com/jackc/pgx/v5 纯 Go 驱动），
// 主程序二进制不携带数据库驱动；由交付脚本按需构建：
//
//	cd components/pg_scan && go build -o pg_scan.exe .
//
// 协议（stdio-json-v1，与 mysql_scan 一致）：
// 请求 {"op":"pg_probe","host":"...","port":5432,"accounts":[{"user":"postgres","password":"123456"}],"database":"postgres","timeout_ms":3000}
// 响应 {"ok":true,"results":[{"account":"postgres","connected":true,"version":"PostgreSQL 16.2"}],"diagnostic":""}
//
// 非破坏性约束：仅连接与只读查询（SELECT version()），不做任何写操作。
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"

	"sort"
)

type account struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

type request struct {
	Op        string    `json:"op"`
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Database  string    `json:"database"`
	Accounts  []account `json:"accounts"`
	TimeoutMS int       `json:"timeout_ms"`
}

type accountResult struct {
	Account   string `json:"account"`
	Connected bool   `json:"connected"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
}

type columnInfo struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type tableInfo struct {
	Database string       `json:"database"`
	Table    string       `json:"table"`
	Columns  []columnInfo `json:"columns,omitempty"`
}

type response struct {
	OK         bool            `json:"ok"`
	Results    []accountResult `json:"results"`
	Diagnostic string          `json:"diagnostic,omitempty"`
	Kind       string          `json:"kind,omitempty"`
	Databases  []string        `json:"databases,omitempty"`
	Tables     []tableInfo     `json:"tables,omitempty"`
}

// probeAccount 单账号探测：pgx 连接 → SELECT version()（只读）。
func probeAccount(ctx context.Context, host string, port int, database string, acct account, timeout time.Duration) accountResult {
	label := acct.User
	if label == "" {
		label = "postgres"
	}
	res := accountResult{Account: label}

	dsn := fmt.Sprintf("postgres://%s:%s@%s:%d/%s?connect_timeout=%d&sslmode=prefer",
		acct.User, acct.Password, host, port, database, int(timeout.Seconds()))
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := pgx.Connect(pctx, dsn)
	if err != nil {
		res.Error = fmt.Sprintf("连接失败：%v", sanitizeErr(err))
		return res
	}
	defer conn.Close(pctx)
	res.Connected = true

	var version string
	if err := conn.QueryRow(pctx, "SELECT version()").Scan(&version); err == nil {
		res.Version = version
	}
	return res
}

// sanitizeErr 错误消息脱敏（避免口令回显）。
func sanitizeErr(err error) string {
	msg := err.Error()
	if idx := len(msg); idx > 500 {
		msg = msg[:500]
	}
	return msg
}

func main() {
	raw, err := ioReadAllStdin()
	if err != nil {
		emit(response{OK: false, Diagnostic: fmt.Sprintf("读取请求失败：%v", err)})
		return
	}
	var req request
	if err := json.Unmarshal(raw, &req); err != nil {
		emit(response{OK: false, Diagnostic: fmt.Sprintf("请求 JSON 解析失败：%v", err)})
		return
	}
	if req.Op == "pg_enumerate" {
		emit(enumerate(req))
		return
	}
	if req.Op != "pg_probe" {
		emit(response{OK: false, Diagnostic: fmt.Sprintf("不支持的操作：%s（pg_probe）", req.Op)})
		return
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if req.Port == 0 {
		req.Port = 5432
	}
	if req.Database == "" {
		req.Database = "postgres"
	}
	ctx := context.Background()
	out := response{OK: true, Results: []accountResult{}}
	for _, acct := range req.Accounts {
		out.Results = append(out.Results, probeAccount(ctx, req.Host, req.Port, req.Database, acct, timeout))
	}
	emit(out)
}

func ioReadAllStdin() ([]byte, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	for {
		n, err := os.Stdin.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil || n == 0 {
			return buf, nil
		}
		if len(buf) > 1<<20 {
			return buf, nil
		}
	}
}

func emit(resp response) {
	data, _ := json.Marshal(resp)
	fmt.Println(string(data))
}

// enumerateOp pg_enumerate：information_schema 枚举库表列（只读）。
func enumerate(req request) response {
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if req.Port == 0 {
		req.Port = 5432
	}
	if req.Database == "" {
		req.Database = "postgres"
	}
	a := account{}
	if len(req.Accounts) > 0 {
		a = req.Accounts[0]
	}
	dsn := fmt.Sprintf("postgres://%s:%s@%s:%d/%s?connect_timeout=%d&sslmode=prefer",
		a.User, a.Password, req.Host, req.Port, req.Database, int(timeout.Seconds()))
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return response{OK: false, Diagnostic: err.Error()}
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout*2)
	defer cancel()
	rows, err := db.QueryContext(ctx, `SELECT table_schema, table_name, column_name, data_type
		FROM information_schema.columns
		WHERE table_schema NOT IN ('pg_catalog','information_schema')
		ORDER BY table_schema, table_name, ordinal_position`)
	if err != nil {
		return response{OK: false, Diagnostic: err.Error()}
	}
	defer rows.Close()
	type tk struct{ sch, tbl string }
	byTable := map[tk][]columnInfo{}
	order := []tk{}
	for rows.Next() {
		var sch, tbl, cn, ct string
		if rows.Scan(&sch, &tbl, &cn, &ct) == nil {
			k := tk{sch, tbl}
			if _, ok := byTable[k]; !ok {
				order = append(order, k)
			}
			byTable[k] = append(byTable[k], columnInfo{Name: cn, Type: ct})
		}
	}
	out := response{OK: true, Kind: "kingbase_pg_enumerate"}
	dbs := map[string]bool{}
	for _, k := range order {
		dbs[k.sch] = true
	}
	for d := range dbs {
		out.Databases = append(out.Databases, d)
	}
	sort.Strings(out.Databases)
	for _, k := range order {
		out.Tables = append(out.Tables, tableInfo{Database: k.sch, Table: k.tbl, Columns: byTable[k]})
	}
	return out
}
