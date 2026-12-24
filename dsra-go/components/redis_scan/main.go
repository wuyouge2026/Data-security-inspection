// redis_scan —— 可选组件：Redis 直连检测（未授权/弱口令，RESP 协议纯标准库实现）。
//
// 独立模块（零第三方依赖，主程序二进制不携带 Redis 协议实现）；由交付脚本按需构建：
//
//	cd components/redis_scan && go build -o redis_scan.exe .
//
// 协议（stdio-json-v1，与 mysql_scan 一致）：
// 请求 {"op":"redis_probe","host":"...","port":6379,"accounts":[{"user":"default","password":"123456"}],"timeout_ms":3000}
// 响应 {"ok":true,"results":[{"account":"default","authed":true,"connected":true,"info":"Redis ver=7.2.4"}],"diagnostic":""}
//
// 非破坏性约束：仅执行 AUTH/PING/INFO 只读命令（无任何写操作）。
// 未授权场景：无 accounts 或空口令 AUTH 通过即记 unauth=true。
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

type account struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

type request struct {
	Op        string    `json:"op"`
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Accounts  []account `json:"accounts"`
	TimeoutMS int       `json:"timeout_ms"`
}

type accountResult struct {
	Account   string `json:"account"`
	Connected bool   `json:"connected"`
	Authed    bool   `json:"authed"`
	Unauth    bool   `json:"unauth,omitempty"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
}

type response struct {
	OK         bool            `json:"ok"`
	Results    []accountResult `json:"results"`
	Diagnostic string          `json:"diagnostic"`
}

// RESP 命令编码（RESP 数组）。
func respCommand(args ...string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	return []byte(b.String())
}

// readReply 读取单条 RESP 回复（简化：+/-/:/$/* 五类首行 + 内联读取）。
func readReply(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) == 0 {
		return "", fmt.Errorf("空回复")
	}
	switch line[0] {
	case '+', ':':
		return line[1:], nil
	case '-':
		return "", fmt.Errorf("%s", line[1:])
	case '$':
		n, _ := strconv.Atoi(line[1:])
		if n < 0 {
			return "", nil
		}
		buf := make([]byte, n+2)
		if _, err := ioReadFull(r, buf); err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	case '*':
		n, _ := strconv.Atoi(line[1:])
		parts := []string{}
		for i := 0; i < n; i++ {
			p, err := readReply(r)
			if err != nil {
				parts = append(parts, err.Error())
			} else {
				parts = append(parts, p)
			}
		}
		return strings.Join(parts, "|"), nil
	default:
		return line, nil // 内联命令回复
	}
}

func ioReadFull(r *bufio.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// probeAccount 单账号探测：连接 → AUTH（可选）→ PING → INFO server 取版本。
func probeAccount(host string, port int, acct account, timeout time.Duration) accountResult {
	label := acct.User
	if label == "" {
		label = "default"
	}
	if acct.Password == "" {
		label = "(空口令)"
	}
	res := accountResult{Account: label}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		res.Error = fmt.Sprintf("连接失败：%v", err)
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	r := bufio.NewReader(conn)

	connected := true
	res.Connected = connected

	// AUTH（有凭据才发送；空口令跳过 AUTH 直接 PING 判定未授权）
	hasCred := acct.Password != "" || acct.User != "" && acct.User != "default"
	if acct.Password != "" {
		authArgs := []string{"AUTH"}
		if acct.User != "" && acct.User != "default" {
			authArgs = append(authArgs, acct.User)
		}
		authArgs = append(authArgs, acct.Password)
		if _, err := conn.Write(respCommand(authArgs...)); err != nil {
			res.Error = fmt.Sprintf("AUTH 发送失败：%v", err)
			return res
		}
		if _, err := readReply(r); err != nil {
			res.Error = fmt.Sprintf("AUTH 被拒绝：%v", err)
			return res
		}
		res.Authed = true
	}

	// PING：无凭据可达即未授权
	if _, err := conn.Write(respCommand("PING")); err != nil {
		res.Error = fmt.Sprintf("PING 失败：%v", err)
		return res
	}
	if reply, err := readReply(r); err == nil && reply == "PONG" {
		if !hasCred {
			res.Unauth = true
		}
		res.Authed = true
	}

	// INFO server 取版本（只读）
	if _, err := conn.Write(respCommand("INFO", "server")); err == nil {
		if info, err := readReply(r); err == nil {
			for _, line := range strings.Split(info, "\r\n") {
				if strings.HasPrefix(line, "redis_version:") {
					res.Version = strings.TrimPrefix(line, "redis_version:")
					break
				}
			}
		}
	}
	return res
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
	if req.Op != "redis_probe" {
		emit(response{OK: false, Diagnostic: fmt.Sprintf("不支持的操作：%s（仅 redis_probe）", req.Op)})
		return
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if req.Port == 0 {
		req.Port = 6379
	}
	accounts := req.Accounts
	if len(accounts) == 0 {
		accounts = []account{{}} // 未提供凭据 → 未授权检测
	}
	out := response{OK: true, Results: []accountResult{}}
	for _, acct := range accounts {
		out.Results = append(out.Results, probeAccount(req.Host, req.Port, acct, timeout))
	}
	emit(out)
}

func ioReadAllStdin() ([]byte, error) {
	stat, _ := os.Stdin.Stat()
	if stat == nil {
		return nil, fmt.Errorf("stdin 不可用")
	}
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
