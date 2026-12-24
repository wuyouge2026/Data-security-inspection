// mongodb_scan —— 可选组件：MongoDB 探测（OP_MSG hello，零依赖 socket）。
//
// 发送 OP_MSG {"hello":1,"helloOk":true}（int32 长度头）→ 解析 version 字段（AC-011）。
// 仅只读 hello 握手，非破坏性。
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

type request struct {
	Op        string `json:"op"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	TimeoutMS int    `json:"timeout_ms"`
}

type versionResult struct {
	Connected bool   `json:"connected"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
}

type response struct {
	OK      bool          `json:"ok"`
	Kind    string        `json:"kind"`
	Result  versionResult `json:"result"`
	Diagnostic string     `json:"diagnostic"`
}

// buildOPMsgHello 构造 OP_MSG hello 包（msgHeader 16B + opCode 2013 + flag 4 + body BSON）。
func buildOPMsgHello() []byte {
	// BSON body: {hello:1, helloOk:true, $db:"admin"}
	bson := []byte{
		0x08, 'h', 'e', 'l', 'l', 'o', 0x00, 0x01,             // hello: true (bool 01)
		0x08, 'h', 'e', 'l', 'l', 'o', 'O', 'k', 0x00, 0x01,   // helloOk: true
		0x02, '$', 'd', 'b', 0x00, 0x07, 0x00, 0x00, 0x00,     // $db: "admin" (str len 7 含 null)
		'a', 'd', 'm', 'i', 'n', 0x00,
		0x00,                                                  // BSON 终止
	}
	binary.LittleEndian.PutUint32(bson[20-4:20-4], 0) // no-op placeholder 修正
	// 修正 $db 字符串长度（6 字符 + null = 7）——上方已写 0x07
	bsonLen := len(bson)
	total := 16 + 4 + 4 + bsonLen
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[0:], uint32(total))   // messageLength
	binary.LittleEndian.PutUint32(hdr[4:], 1)               // requestID
	binary.LittleEndian.PutUint32(hdr[8:], 0)               // responseTo
	binary.LittleEndian.PutUint32(hdr[12:], 2013)           // OP_MSG
	flag := make([]byte, 4)
	out := append(hdr, flag...)
	return append(out, bson...)
}

func main() {
	raw := readStdin()
	var req request
	if json.Unmarshal(raw, &req) != nil || req.Op != "mongo_probe" {
		emit(response{OK: false, Diagnostic: "请求不合法（op 须为 mongo_probe）"})
		return
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if req.Port == 0 {
		req.Port = 27017
	}
	out := response{OK: true, Kind: "mongodb"}
	conn, err := net.DialTimeout("tcp",
		net.JoinHostPort(req.Host, strconv.Itoa(req.Port)), timeout)
	if err != nil {
		out.Result.Error = fmt.Sprintf("连接失败：%v", err)
		emit(out)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(buildOPMsgHello()); err != nil {
		out.Result.Error = fmt.Sprintf("hello 发送失败：%v", err)
		emit(out)
		return
	}
	buf := make([]byte, 4096)
	n, rerr := conn.Read(buf)
	if rerr != nil || n < 21 {
		out.Result.Error = "hello 回应不足"
		emit(out)
		return
	}
	body := buf[16:]
	// 简化解析：在 BSON 文本中找 "version" 后的字符串
	// 更稳：扫描文档内的字符串 "version\x00" 紧随 int32 长度 + 内容
	s := string(body)
	if idx := strings.Index(s, "version\x00"); idx >= 0 {
		// version\x00 后是 int32 长度 + 字符串 + null
		start := idx + len("version\x00")
		if start+4 <= len(s) {
			strLen := int(binary.LittleEndian.Uint32([]byte{s[start], s[start+1], s[start+2], s[start+3]}))
			if strLen > 0 && start+4+int(strLen) <= len(s) {
				out.Result.Version = strings.TrimRight(s[start+4:start+4+strLen], "\x00")
				out.Result.Connected = true
			}
		}
	}
	if !out.Result.Connected && out.Result.Error == "" {
		out.Result.Error = "回应中未解析出 version（可能需认证或为非 Mongo 服务）"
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
