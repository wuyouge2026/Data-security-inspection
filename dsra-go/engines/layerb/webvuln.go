package layerb

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"dsra-go/engines"
)

// ---------------------------------------------------------------------------
// Web 非破坏性漏洞探测引擎（F3）
//
// 设计约束（继承工具箱原则）：
//   - 仅 GET 只读探测，不注入破坏性载荷（无文件上传/无写入操作）；
//   - 请求上限 + 限速，避免对目标系统造成冲击；
//   - 同源约束：所有探测请求的目标 Host 必须与基础 URL 一致；
//   - RequiresAuth=true；判定为草稿转人工确认。
// 覆盖：安全响应头缺失、目录遍历、SQL 错误注入探测、XSS 反射探测。
// ---------------------------------------------------------------------------

var sqlErrorSignatures = []*regexp.Regexp{
	regexp.MustCompile(`(?i)you have an error in your sql syntax`),
	regexp.MustCompile(`(?i)mysql_fetch|mysqli?_|ORA-\d{5}`),
	regexp.MustCompile(`(?i)psql:.*(ERROR|FATAL)`),
	regexp.MustCompile(`(?i)sqlite3?\.(query|exec)`),
	regexp.MustCompile(`(?i)unclosed quotation mark`),
	regexp.MustCompile(`(?i)warning:.*\bsql\b`),
}

var xssMarkerPrefix = "DSRAPROBE"

type webProbeFinding struct {
	RuleID, ItemCode, Verdict, Summary, Detail string
}

// WebVulnEngine Web 非破坏性漏洞探测引擎。
type WebVulnEngine struct {
	MaxRequests int           // 请求上限（默认 12）
	RateDelay   time.Duration // 请求间隔（默认 150ms）
	HTTPClient  *http.Client
	Now         time.Time // 判定注入（测试）
}

// Spec 引擎描述（主动核查：须授权门禁）。
func (e *WebVulnEngine) Spec() engines.EngineSpec {
	return engines.EngineSpec{
		ID:           "web_vuln_scan",
		Layer:        engines.LayerB,
		Version:      "1.0.0",
		Capabilities: []string{"web_probe", "security_headers", "traversal", "sqli_probe", "xss_reflect"},
		RequiresAuth: true,
	}
}

func (e *WebVulnEngine) limits() (int, time.Duration) {
	mr, rd := e.MaxRequests, e.RateDelay
	if mr <= 0 {
		mr = 12
	}
	if rd <= 0 {
		rd = 150 * time.Millisecond
	}
	return mr, rd
}

func (e *WebVulnEngine) client() *http.Client {
	if e.HTTPClient != nil {
		return e.HTTPClient
	}
	return &http.Client{Timeout: 5 * time.Second}
}

// Run 执行探测（Target 为基础 URL，如 http://host:8080/app/）。
func (e *WebVulnEngine) Run(ctx engines.RunContext) (*engines.EngineResult, error) {
	base := strings.TrimRight(ctx.Target, "/")
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("基础 URL 非法（须为 http/https）: %q", ctx.Target)
	}
	maxReq, rateDelay := e.limits()
	client := e.client()
	findings := []webProbeFinding{}
	requests := 0

	// AUD-P2-11：取消桥接每 Run 一次（原先每请求桥接一次泄漏 goroutine）。
	runCtx, runCancel := ctx2BG(ctx)
	defer runCancel()

	doGet := func(rawurl string) (int, http.Header, string, error) {
		if requests >= maxReq {
			return 0, nil, "", fmt.Errorf("请求上限 %d 已达到", maxReq)
		}
		requests++
		req, rerr := http.NewRequestWithContext(runCtx, "GET", rawurl, nil)
		if rerr != nil {
			return 0, nil, "", rerr
		}
		resp, rerr := client.Do(req)
		if rerr != nil {
			return 0, nil, "", rerr
		}
		defer resp.Body.Close()
		var body strings.Builder
		buf := make([]byte, 65536)
		n, _ := resp.Body.Read(buf)
		body.Write(buf[:n])
		return resp.StatusCode, resp.Header, body.String(), nil
	}

	// 1. 安全响应头缺失
	sc, header, _, baseErr := doGet(base)
	if baseErr == nil {
		missing := []string{}
		for _, h := range []string{"X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy", "Strict-Transport-Security"} {
			if header.Get(h) == "" {
				missing = append(missing, h)
			}
		}
		if len(missing) > 0 {
			findings = append(findings, webProbeFinding{
				RuleID: "WEB-SEC-HEADERS", ItemCode: "3-5-1-002", Verdict: engines.VerdictPartial,
				Summary: fmt.Sprintf("安全响应头缺失 %d 项：%s", len(missing), strings.Join(missing, "、")),
				Detail:  fmt.Sprintf("探测 GET %s → %d；建议补充缺失的安全响应头。", base, sc),
			})
		} else {
			findings = append(findings, webProbeFinding{
				RuleID: "WEB-SEC-HEADERS", ItemCode: "3-5-1-002", Verdict: engines.VerdictPass,
				Summary: "安全响应头齐备", Detail: fmt.Sprintf("探测 GET %s → %d", base, sc),
			})
		}
		if srv := header.Get("Server"); srv != "" {
			findings = append(findings, webProbeFinding{
				RuleID: "WEB-SERVER-BANNER", ItemCode: "3-5-1-002", Verdict: engines.VerdictPartial,
				Summary: fmt.Sprintf("服务器版本信息暴露：%s", srv),
				Detail:  "建议移除/模糊化 Server 与 X-Powered-By 响应头。",
			})
		}
	}

	// 同源校验辅助
	sameHost := func(raw string) bool {
		u2, e2 := url.Parse(raw)
		return e2 == nil && u2.Host == u.Host
	}

	// 2. 目录遍历探测（只读 GET）
	traversalPaths := []string{"/../../../../etc/passwd", "/..%2f..%2f..%2fetc%2fpasswd"}
	for _, tp := range traversalPaths {
		if requests >= maxReq {
			break
		}
		raw := base + tp
		if !sameHost(raw) {
			continue
		}
		time.Sleep(rateDelay)
		sc, _, body, herr := doGet(raw)
		if herr != nil {
			continue
		}
		if sc == 200 && strings.Contains(body, "root:") {
			findings = append(findings, webProbeFinding{
				RuleID: "WEB-TRAVERSAL", ItemCode: "3-5-1-002", Verdict: engines.VerdictFail,
				Summary: fmt.Sprintf("目录遍历探测命中（路径 %s 返回敏感文件内容）", tp),
				Detail:  "建议修复路径拼接并规范化校验；本探测为只读 GET。",
			})
			break
		}
	}

	// 3. SQL 错误注入探测（GET 参数追加探测串，只读）
	probeURL := base + "?dsra_probe=1%27"
	time.Sleep(rateDelay)
	if _, _, body, herr := doGet(probeURL); herr == nil {
		for _, sig := range sqlErrorSignatures {
			if sig.MatchString(body) {
				findings = append(findings, webProbeFinding{
					RuleID: "WEB-SQLI-ERR", ItemCode: "3-5-1-002", Verdict: engines.VerdictPartial,
					Summary: "GET 参数探测触发数据库错误回显（疑似注入点，转人工确认）",
					Detail:  "探测串：dsra_probe=1'；仅只读 GET，未做任何数据变更。",
				})
				break
			}
		}
	}

	// 4. XSS 反射探测（无害标记）
	marker := xssMarkerPrefix + "7X9"
	time.Sleep(rateDelay)
	if _, _, body, herr := doGet(base + "?dsra_probe=" + url.QueryEscape("<"+marker+">")); herr == nil {
		if strings.Contains(body, "<"+marker+">") {
			findings = append(findings, webProbeFinding{
				RuleID: "WEB-XSS-REFLECT", ItemCode: "3-5-1-002", Verdict: engines.VerdictPartial,
				Summary: "GET 参数值未编码直接反射（疑似 XSS，转人工确认）",
				Detail:  "无害标记 " + marker + " 被原样回显。",
			})
		}
	}

	// 组装引擎结果
	var out []engines.Finding
	for _, f := range findings {
		out = append(out, engines.Finding{
			RuleID: f.RuleID, ItemCode: f.ItemCode, Verdict: f.Verdict,
			Summary: f.Summary, Detail: f.Detail,
		})
	}
	if len(out) == 0 && baseErr != nil {
		out = append(out, engines.Finding{
			RuleID: "WEB-UNREACHABLE", ItemCode: "3-6-1-002", Verdict: engines.VerdictError,
			Summary: fmt.Sprintf("目标不可达：%v", baseErr),
		})
	}
	if len(out) == 0 {
		out = append(out, engines.Finding{
			RuleID: "WEB-NO-FINDING", ItemCode: "3-5-1-002", Verdict: engines.VerdictNotFound,
			Summary: "探测完成，未发现可自动判定的风险项",
		})
	}
	if ctx.Progress != nil {
		ctx.Progress(100, fmt.Sprintf("web probe done, requests=%d", requests))
	}
	return &engines.EngineResult{EngineID: e.Spec().ID, Version: e.Spec().Version, Findings: out}, nil
}

// ctx2BG 将引擎运行上下文转换为 context（取消信号桥接）；
// AUD-P2-11：返回 cancel 由调用方 defer 调用，桥接 goroutine 随 Run 结束退出。
func ctx2BG(ctx engines.RunContext) (context.Context, context.CancelFunc) {
	bg := context.Background()
	if ctx.Cancel == nil {
		return bg, func() {}
	}
	c, cancelFn := context.WithCancel(bg)
	go func() {
		select {
		case <-ctx.Cancel:
			cancelFn()
		case <-c.Done():
		}
	}()
	return c, cancelFn
}
