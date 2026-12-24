// kingbase_scan —— 可选组件：金仓（KingbaseES）直连检测（复用 PG 协议，kind=kingbase）。
//
// 金仓兼容 PostgreSQL 通信协议（默认端口 54321）；真实登录验证 + SELECT version()。
// 构建：cd components/kingbase_scan && go build -o kingbase_scan.exe .（需 pgx）。
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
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

type response struct {
	OK         bool            `json:"ok"`
	Kind       string          `json:"kind"`
	Results    []accountResult `json:"results"`
	Diagnostic string          `json:"diagnostic"`
}

func main() {
	raw := readStdin()
	var req request
	if json.Unmarshal(raw, &req) != nil || req.Op != "kingbase_probe" {
		emit(response{OK: false, Diagnostic: "请求不合法（op 须为 kingbase_probe）"})
		return
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if req.Port == 0 {
		req.Port = 54321
	}
	if req.Database == "" {
		req.Database = "test"
	}
	out := response{OK: true, Kind: "kingbase", Results: []accountResult{}}
	for _, acct := range req.Accounts {
		res := accountResult{Account: acct.User}
		dsn := fmt.Sprintf("postgres://%s:%s@%s:%d/%s?connect_timeout=%d&sslmode=prefer",
			acct.User, acct.Password, req.Host, req.Port, req.Database, int(timeout.Seconds()))
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		db, err := sql.Open("pgx", dsn)
		if err == nil {
			var version string
			if qerr := db.QueryRowContext(ctx, "SELECT version()").Scan(&version); qerr == nil {
				res.Connected = true
				res.Version = version
			} else {
				res.Error = qerr.Error()
			}
			db.Close()
		} else {
			res.Error = err.Error()
		}
		cancel()
		out.Results = append(out.Results, res)
	}
	emit(out)
}

func readStdin() []byte {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	for {
		n, err := os.Stdin.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil || n == 0 || len(buf) > 1<<20 {
			return buf
		}
	}
}

func emit(resp response) {
	data, _ := json.Marshal(resp)
	fmt.Println(string(data))
}
