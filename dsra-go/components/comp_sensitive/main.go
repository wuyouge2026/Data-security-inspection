// comp_sensitive —— 参考可选组件（stdio-json-v1 协议）。
//
// 协议：stdin 收 JSON 请求 {"op":"scan_text","text":"..."}，
// stdout 回 JSON 响应 {"ok":true,"hits":[{"pattern_id","count","samples"}]}。
// 自包含实现（零依赖），演示组件协议端到端；生产组件可携带更重逻辑
// （如数据库驱动弱口令检测）而不进入主程序二进制。
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

type request struct {
	Op   string `json:"op"`
	Text string `json:"text"`
}

type hit struct {
	PatternID string   `json:"pattern_id"`
	Count     int      `json:"count"`
	Samples   []string `json:"samples"`
}

type response struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Version string `json:"version"`
	Hits    []hit  `json:"hits,omitempty"`
}

var weights = [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}

func validIDCard(num string) bool {
	if len(num) != 18 {
		return false
	}
	u := strings.ToUpper(num)
	total := 0
	for i := 0; i < 17; i++ {
		if u[i] < '0' || u[i] > '9' {
			return false
		}
		total += int(u[i]-'0') * weights[i]
	}
	return "10X98765432"[total%11] == u[17]
}

func luhnValid(num string) bool {
	total, alt := 0, false
	for i := len(num) - 1; i >= 0; i-- {
		d := int(num[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		total += d
		alt = !alt
	}
	return total%10 == 0
}

var (
	idRe    = regexp.MustCompile(`[0-9]{17}[0-9Xx]`)
	mobRe   = regexp.MustCompile(`1[3-9][0-9]{9}`)
	bankRe  = regexp.MustCompile(`[0-9]{13,19}`)
)

func mask(s string, pre, suf int) string {
	r := []rune(s)
	if len(r) <= pre+suf {
		return strings.Repeat("*", len(r))
	}
	return string(r[:pre]) + strings.Repeat("*", len(r)-pre-suf) + string(r[len(r)-suf:])
}

func scanText(text string) []hit {
	var hits []hit
	idCount, idSamples := 0, []string{}
	for _, m := range idRe.FindAllString(text, -1) {
		if validIDCard(m) {
			idCount++
			if len(idSamples) < 3 {
				idSamples = append(idSamples, mask(m, 6, 4))
			}
		}
	}
	if idCount > 0 {
		hits = append(hits, hit{PatternID: "SENS-IDCARD", Count: idCount, Samples: idSamples})
	}
	mobCount := 0
	for _, m := range mobRe.FindAllString(text, -1) {
		mobCount++
		_ = m
	}
	if mobCount > 0 {
		hits = append(hits, hit{PatternID: "SENS-MOBILE", Count: mobCount})
	}
	bankCount, bankSamples := 0, []string{}
	for _, m := range bankRe.FindAllString(text, -1) {
		if luhnValid(m) {
			bankCount++
			if len(bankSamples) < 3 {
				bankSamples = append(bankSamples, mask(m, 0, 4))
			}
		}
	}
	if bankCount > 0 {
		hits = append(hits, hit{PatternID: "SENS-BANKCARD", Count: bankCount, Samples: bankSamples})
	}
	return hits
}

func main() {
	var req request
	dec := json.NewDecoder(os.Stdin)
	if err := dec.Decode(&req); err != nil {
		resp := response{OK: false, Error: fmt.Sprintf("request parse: %v", err), Version: "1.0.0"}
		out, _ := json.Marshal(resp)
		fmt.Println(string(out))
		os.Exit(1)
	}
	resp := response{OK: true, Version: "1.0.0"}
	switch req.Op {
	case "scan_text":
		resp.Hits = scanText(req.Text)
	case "ping":
	default:
		resp.OK = false
		resp.Error = "unknown op: " + req.Op
	}
	out, _ := json.Marshal(resp)
	fmt.Println(string(out))
}
