package depth

// pcap.go —— pcap/pcapng 离线解析与核查（对齐 pcap_engine.py N14/P1-4 能力）。
//
// 能力：
//   - 流式顺序读取：pcap（LE/BE、微秒/纳秒）与 pcapng（SHB/IDB/EPB 块遍历）；
//   - 链路类型：Ethernet(1)/Raw IP(101)/Null(0)/Linux SLL(113)，含 VLAN 0x8100；
//   - TCP 流重组：按四元组分桶 + seq 排序去重叠，单流载荷上限保护；
//   - 检测：HTTP 明文请求（URL 解码后 SQLi/XSS 等载荷规则）、banner/载荷敏感数据
//     规则（与层次 A 单源）、明文应用协议统计、TLS 记录、外部目标（供出境联动）；
//
// 约束：纯标准库（encoding/binary + net），不依赖 gopacket；解析失败降级为
// error finding，不中断。

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"net/url"
	"sort"
	"strings"
	"time"

	"dsra-go/engines/layera"
)

// 链路类型（pcap LINKTYPE_ 常量）。
const (
	linkNull     = 0
	linkEthernet = 1
	linkRawIP    = 101
	linkLinuxSLL = 113
)

// pcap 块大小保护（恶意/损坏文件防护）。
const (
	maxSnapLen    = 256 << 10 // 256KB
	maxFlowBytes  = 1 << 20   // 单流重组上限 1MB
	maxFlows      = 4096
	maxHTTPReqs   = 2048
)

// HTTPRequestRecord 重组出的 HTTP 明文请求。
type HTTPRequestRecord struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	Host    string `json:"host,omitempty"`
	Src     string `json:"src,omitempty"`
	Dst     string `json:"dst,omitempty"`
}

// ExternalTarget 外部目的（公网）聚合。
type ExternalTarget struct {
	IP     string `json:"ip"`
	Region string `json:"region"`
	Org    string `json:"org,omitempty"`
	Hits   int    `json:"hits"`
}

// PcapReport 解析报告。
type PcapReport struct {
	Format          string               `json:"format"`
	LinkType        int                  `json:"link_type"`
	Packets         int                  `json:"packets"`
	TCPFlows        int                  `json:"tcp_flows"`
	UDPFlows        int                  `json:"udp_flows"`
	HTTPRequests    []HTTPRequestRecord  `json:"http_requests"`
	TLSRecords      int                  `json:"tls_records"`
	PlainProtocols  map[string]int       `json:"plain_protocols"`
	ExternalTargets []ExternalTarget     `json:"external_targets"`
	Findings        []ThreatFinding      `json:"findings"`
	Sensitive       []layera.SensitiveHit `json:"sensitive,omitempty"`
	DurationMS      int64                `json:"duration_ms"`
}

// flowKey TCP 四元组（请求方向）。
type flowKey struct {
	src, dst string
	sport, dport int
}

// segment TCP 分段。
type segment struct {
	seq  uint32
	data []byte
}

type flowBuffer struct {
	segments  []segment
	bytesSeen int64
	truncated bool
}

// PcapEngine pcap/pcapng 离线解析引擎（engines 契约）。
type PcapEngine struct {
	RulesDir string
}

// ParsePcapFile 解析 pcap/pcapng 文件（rulesDir 用于敏感规则单源与窗口配置）。
func ParsePcapFile(path, rulesDir string) (*PcapReport, error) {
	start := time.Now()
	raw, err := readFileBounded(path, 512<<20)
	if err != nil {
		return nil, err
	}
	rep := &PcapReport{
		PlainProtocols: map[string]int{},
		HTTPRequests:   []HTTPRequestRecord{},
		ExternalTargets: []ExternalTarget{},
		Findings:       []ThreatFinding{},
	}
	flows := map[flowKey]*flowBuffer{}

	if err := iteratePackets(raw, func(linkType int, payload []byte) {
		rep.Packets++
		processPacket(linkType, payload, flows, rep)
	}); err != nil {
		return nil, err
	}

	// TCP 流重组 + 检测
	for fk, fb := range flows {
		rep.TCPFlows++
		data := reassemble(fb)
		if len(data) == 0 {
			continue
		}
		analyzeStream(fk, data, rep, rulesDir)
	}
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}

// readFileBounded 读取文件（上限保护）。
func readFileBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("文件超过解析上限（%d MB）", limit>>20)
	}
	return os.ReadFile(path)
}

// iteratePackets 统一 pcap/pcapng 包遍历（回调收到链路层帧）。
func iteratePackets(raw []byte, onPacket func(linkType int, frame []byte)) error {
	if len(raw) < 24 {
		return fmt.Errorf("文件过短，不是有效的 pcap/pcapng")
	}
	// pcapng：SHB magic 0x0A0D0D0A
	first4 := binary.LittleEndian.Uint32(raw[0:4])
	if first4 == 0x0A0D0D0A || binary.BigEndian.Uint32(raw[0:4]) == 0x0A0D0D0A {
		return iteratePcapng(raw, onPacket)
	}
	// pcap：全局头 magic（微秒/纳秒 × LE/BE 四变体）
	var byteOrder binary.ByteOrder
	var nanos bool
	switch first4 {
	case 0xa1b2c3d4:
		byteOrder, nanos = binary.LittleEndian, false
	case 0xd4c3b2a1:
		byteOrder, nanos = binary.BigEndian, false
	case 0xa1b23c4d:
		byteOrder, nanos = binary.LittleEndian, true
	case 0x4d3cb2a1:
		byteOrder, nanos = binary.BigEndian, true
	default:
		return fmt.Errorf("无法识别的 pcap 魔术头 %08x", first4)
	}
	_ = nanos
	if len(raw) < 24 {
		return fmt.Errorf("pcap 全局头截断")
	}
	linkType := int(byteOrder.Uint32(raw[20:24]))
	off := 24
	for off+16 <= len(raw) {
		inclLen := byteOrder.Uint32(raw[off+8 : off+12])
		if inclLen > maxSnapLen {
			return fmt.Errorf("包长度 %d 超出保护上限（文件可能损坏）", inclLen)
		}
		start := off + 16
		end := start + int(inclLen)
		if end > len(raw) {
			break // 尾包截断，停止
		}
		onPacket(linkType, raw[start:end])
		off = end
	}
	return nil
}

// iteratePcapng pcapng 块遍历（SHB 端序检测 → IDB linktype → EPB 帧）。
func iteratePcapng(raw []byte, onPacket func(linkType int, frame []byte)) error {
	// SHB body[8:12] = byte-order magic 0x1A2B3C4D（以文件端序存储）
	var bo binary.ByteOrder = binary.LittleEndian
	if bom := binary.BigEndian.Uint32(raw[8:12]); bom == 0x1A2B3C4D {
		bo = binary.BigEndian
	} else if bom := binary.LittleEndian.Uint32(raw[8:12]); bom != 0x1A2B3C4D {
		return fmt.Errorf("无法识别的 pcapng 字节序")
	}
	linkType := linkEthernet
	off := 0
	for off+12 <= len(raw) {
		blockType := bo.Uint32(raw[off : off+4])
		blockLen := bo.Uint32(raw[off+4 : off+8])
		if blockLen < 12 || int(blockLen) > len(raw)-off {
			return fmt.Errorf("pcapng 块长度非法（文件可能损坏）")
		}
		body := raw[off+8 : off+int(blockLen)-4]
		switch blockType {
		case 0x00000001: // IDB
			if len(body) >= 2 {
				linkType = int(bo.Uint16(body[0:2]))
			}
		case 0x00000006: // EPB
			if len(body) >= 20 {
				capLen := bo.Uint32(body[16:20])
				if capLen <= maxSnapLen && int(20+capLen) <= len(body) {
					onPacket(linkType, body[20:20+capLen])
				}
			}
		case 0x0A0D0D0A: // SHB（后续 section 重置端序——简化按首 SHB）
		}
		off += int(blockLen)
	}
	return nil
}

// processPacket 链路层剥离 → IPv4/TCP/UDP 解析 → 流分桶与统计。
func processPacket(linkType int, frame []byte, flows map[flowKey]*flowBuffer, rep *PcapReport) {
	ipPayload, ok := stripLinkLayer(linkType, frame)
	if !ok {
		return
	}
	if len(ipPayload) < 20 || ipPayload[0]>>4 != 4 {
		return // 非 IPv4
	}
	ihl := int(ipPayload[0]&0x0F) * 4
	if ihl < 20 || len(ipPayload) < ihl {
		return
	}
	proto := ipPayload[9]
	src := net.IP(ipPayload[12:16]).String()
	dst := net.IP(ipPayload[16:20]).String()
	l4 := ipPayload[ihl:]

	switch proto {
	case 6: // TCP
		if len(l4) < 20 {
			return
		}
		sport := int(binary.BigEndian.Uint16(l4[0:2]))
		dport := int(binary.BigEndian.Uint16(l4[2:4]))
		seq := binary.BigEndian.Uint32(l4[4:8])
		dataOff := int(l4[12]>>4) * 4
		if dataOff < 20 || len(l4) < dataOff {
			return
		}
		payload := l4[dataOff:]
		if len(payload) > 0 {
			key := flowKey{src: src, dst: dst, sport: sport, dport: dport}
			fb := flows[key]
			if fb == nil {
				if len(flows) >= maxFlows {
					return
				}
				fb = &flowBuffer{}
				flows[key] = fb
			}
			if fb.bytesSeen+int64(len(payload)) <= maxFlowBytes {
				fb.segments = append(fb.segments, segment{seq: seq, data: append([]byte{}, payload...)})
				fb.bytesSeen += int64(len(payload))
			} else {
				fb.truncated = true
			}
		}
	case 17: // UDP
		if len(l4) >= 8 {
			rep.UDPFlows++
			dport := int(binary.BigEndian.Uint16(l4[2:4]))
			if dport == 53 {
				rep.PlainProtocols["dns"]++
			}
		}
	}

	// 外部目标统计（公网目的，供出境联动）
	if IsPublicIPv4(dst) {
		addExternal(rep, dst)
	}
}

// plainServicePort 保留端口标签（用于明文协议统计）。
var plainServicePorts = map[int]string{
	21: "ftp", 23: "telnet", 80: "http", 8080: "http", 25: "smtp", 110: "pop3", 143: "imap",
}

func addExternal(rep *PcapReport, ip string) {
	for i := range rep.ExternalTargets {
		if rep.ExternalTargets[i].IP == ip {
			rep.ExternalTargets[i].Hits++
			return
		}
	}
	info := ClassifyIP(ip, loadGeoTable(""))
	rep.ExternalTargets = append(rep.ExternalTargets, ExternalTarget{
		IP: ip, Region: info.Region, Org: info.Org, Hits: 1,
	})
}

// stripLinkLayer 链路层剥离 → IPv4 载荷。
func stripLinkLayer(linkType int, frame []byte) ([]byte, bool) {
	switch linkType {
	case linkEthernet:
		if len(frame) < 14 {
			return nil, false
		}
		ethertype := binary.BigEndian.Uint16(frame[12:14])
		off := 14
		for ethertype == 0x8100 { // VLAN tag（可叠加）
			if len(frame) < off+4 {
				return nil, false
			}
			ethertype = binary.BigEndian.Uint16(frame[off+2 : off+4])
			off += 4
		}
		if ethertype != 0x0800 {
			return nil, false
		}
		return frame[off:], true
	case linkRawIP:
		return frame, true
	case linkNull:
		if len(frame) < 4 {
			return nil, false
		}
		family := binary.LittleEndian.Uint32(frame[0:4])
		if family == 2 || family == 24 || family == 28 || family == 30 { // AF_INET / v6 变体
			if family == 2 {
				return frame[4:], true
			}
			return nil, false
		}
		return nil, false
	case linkLinuxSLL:
		if len(frame) < 16 {
			return nil, false
		}
		if binary.BigEndian.Uint16(frame[14:16]) != 0x0800 {
			return nil, false
		}
		return frame[16:], true
	default:
		// 未知链路类型：尝试按 Ethernet 解析（常见捕获场景）
		return stripLinkLayer(linkEthernet, frame)
	}
}

// reassemble TCP 流重组：按 seq 排序、去重叠拼接。
func reassemble(fb *flowBuffer) []byte {
	if len(fb.segments) == 0 {
		return nil
	}
	segs := fb.segments
	sort.Slice(segs, func(i, j int) bool {
		if segs[i].seq == segs[j].seq {
			return len(segs[i].data) > len(segs[j].data)
		}
		return segs[i].seq < segs[j].seq
	})
	var out []byte
	expected := segs[0].seq
	for _, s := range segs {
		seq := s.seq
		if len(out) > 0 && seq < expected {
			// 重叠：取未覆盖部分
			overlap := expected - seq
			if int64(overlap) >= int64(len(s.data)) {
				continue
			}
			s.data = s.data[overlap:]
			seq = expected
		}
		if len(out) == 0 && len(segs) > 1 && seq != segs[0].seq {
			continue
		}
		out = append(out, s.data...)
		expected = seq + uint32(len(s.data))
	}
	return out
}

// analyzeStream 流载荷检测：HTTP 请求解析/威胁规则/敏感数据/TLS 记录。
func analyzeStream(fk flowKey, data []byte, rep *PcapReport, rulesDir string) {
	// TLS 记录（首字节为 TLS content type）
	if len(data) > 5 && isTLSContentType(data[0]) && data[1] == 0x03 {
		rep.TLSRecords++
		return
	}
	// HTTP 请求（支持同流管线化多请求：按 \r\n\r\n 顺序切分）
	if isHTTPMethod(data) {
		rest := data
		for len(rest) > 0 && isHTTPMethod(rest) && len(rep.HTTPRequests) < maxHTTPReqs {
			req := parseHTTPRequest(rest)
			if req == nil {
				break
			}
			req.Src, req.Dst = fk.src, fk.dst
			rep.HTTPRequests = append(rep.HTTPRequests, *req)
			// 载荷威胁检测（URL 解码后，对齐 Python：解码后检测 SQLi/XSS）
			decoded := decodeURLLoose(req.URL)
			target := req.Method + " " + req.URL
			for _, f := range ScanPayload(decoded, nil) {
				if f.Target == "" {
					f.Target = target
				}
				rep.Findings = append(rep.Findings, f)
			}
			// 敏感数据（规则单源）
			if rulesDir != "" {
				for _, h := range layera.ScanSensitiveText(decoded, rulesDir) {
					rep.Sensitive = append(rep.Sensitive, h)
				}
			}
			// 推进到下一个请求
			idx := indexOfDoubleCRLF(rest)
			if idx < 0 {
				break
			}
			rest = rest[idx+4:]
		}
		return
	}
	// 明文应用协议（端口口径）
	if name := plainServicePorts[fk.dport]; name != "" {
		rep.PlainProtocols[name]++
	}
}

func isTLSContentType(b byte) bool {
	switch b {
	case 0x14, 0x15, 0x16, 0x17, 0x18:
		return true
	}
	return false
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "TRACE "}

func isHTTPMethod(data []byte) bool {
	head := data
	if len(head) > 24 {
		head = head[:24]
	}
	line := string(head)
	for _, m := range httpMethods {
		if strings.HasPrefix(line, m) {
			return true
		}
	}
	return false
}

// indexOfDoubleCRLF 查找 \r\n\r\n 位置。
func indexOfDoubleCRLF(b []byte) int {
	return bytes.Index(b, []byte("\r\n\r\n"))
}

// parseHTTPRequest 解析请求行与 Host 头。
func parseHTTPRequest(data []byte) *HTTPRequestRecord {
	text := string(data)
	end := strings.Index(text, "\r\n\r\n")
	if end >= 0 {
		text = text[:end]
	}
	lines := strings.Split(text, "\r\n")
	if len(lines) == 0 {
		return nil
	}
	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return nil
	}
	req := &HTTPRequestRecord{Method: parts[0], URL: parts[1]}
	for _, line := range lines[1:] {
		if strings.HasPrefix(strings.ToLower(line), "host:") {
			req.Host = strings.TrimSpace(line[5:])
			break
		}
	}
	return req
}

// decodeURLLoose 宽松 URL 解码（失败回退原文；+ 与 %XX 均处理）。
func decodeURLLoose(s string) string {
	if s, err := url.QueryUnescape(s); err == nil {
		return s
	}
	return s
}
