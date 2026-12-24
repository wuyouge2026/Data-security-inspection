// sqlserver_scan —— 可选组件：SQL Server 探测（TDS Prelogin 握手，零依赖 socket）。
//
// 构造 TDS Prelogin 包（type 0x12）→ 读回应判断 SQL Server 版本串（AC-011）。
// 仅握手识别，不登录不查询（非破坏性）；版本探测可选登录路径由后续版本扩展。
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"
)

type request struct {
	Op        string `json:"op"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	TimeoutMS int    `json:"timeout_ms"`
}

type versionResult struct {
	Server      string `json:"server"`
	TDSVersion  string `json:"tds_version"`
	Connected   bool   `json:"connected"`
	VersionNum  uint32 `json:"version_number,omitempty"`
	Error       string `json:"error,omitempty"`
}

type response struct {
	OK      bool           `json:"ok"`
	Kind    string         `json:"kind"`
	Result  versionResult  `json:"result"`
	Diagnostic string      `json:"diagnostic"`
}

// buildPrelogin 构造 TDS Prelogin 包（type 0x12，单 token VERSION 0x00）。
func buildPrelogin() []byte {
	version := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	// Packet Header: type(1) status(1) length(2) spid(2) packetNo(1) pad(1)
	body := []byte{
		0x00,                                   // VERSION token
		0x00, 0x13,                             // offset 高低（13 = header 8 + token 1 + len 2 + ... 简化布局）
		0x00, byte(len(version)),
	}
	body = append(body, version...)
	total := 8 + len(body)
	hdr := make([]byte, 8)
	hdr[0] = 0x12 // Prelogin
	hdr[1] = 0x01 // EOM
	binary.BigEndian.PutUint16(hdr[2:], uint16(total))
	binary.BigEndian.PutUint16(hdr[4:], 0)
	hdr[6] = 1
	hdr[7] = 0
	return append(hdr, body...)
}

func main() {
	raw := readStdin()
	var req request
	if json.Unmarshal(raw, &req) != nil || req.Op != "sqlserver_probe" {
		emit(response{OK: false, Diagnostic: "请求不合法（op 须为 sqlserver_probe）"})
		return
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if req.Port == 0 {
		req.Port = 1433
	}
	out := response{OK: true, Kind: "sqlserver"}
	conn, err := net.DialTimeout("tcp",
		net.JoinHostPort(req.Host, strconv.Itoa(req.Port)), timeout)
	if err != nil {
		out.Result.Error = fmt.Sprintf("连接失败：%v", err)
		emit(out)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(buildPrelogin()); err != nil {
		out.Result.Error = fmt.Sprintf("Prelogin 发送失败：%v", err)
		emit(out)
		return
	}
	buf := make([]byte, 512)
	n, rerr := conn.Read(buf)
	if rerr != nil || n < 9 {
		out.Result.Error = "Prelogin 回应不足（可能非 SQL Server 服务）"
		emit(out)
		return
	}
	if buf[0] != 0x04 && buf[0] != 0x12 {
		out.Result.Error = "回应非 Prelogin Response"
		emit(out)
		return
	}
	out.Result.Connected = true
	out.Result.TDSVersion = fmt.Sprintf("0x%02x", buf[8])
	// 版本号解析（token VERSION 载荷后段 major/minor/build）
	if n >= 22 {
		major := buf[20]
		minor := buf[21]
		build := binary.BigEndian.Uint16(buf[22:min(n-2, 24)])
		out.Result.Server = fmt.Sprintf("SQL Server %d.%d.%d", major, minor, build)
		out.Result.VersionNum = uint32(major)<<24 | uint32(minor)<<16 | uint32(build)
	}
	emit(out)
}

var _ = errors.New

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
