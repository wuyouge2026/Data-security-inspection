package llm

// client.go —— LLM sidecar 客户端（M1-T2；对齐 layera.NLPClient 降级模式）。
//
// 架构：Python sidecar 常驻子进程（ai_llm/sidecar.py，OpenAI 兼容协议指向本地
// Ollama）+ Go LLMClient（生命周期/超时/Disabled 降级）。
// 降级红线（INV-1/INV-4）：sidecar 启动失败/超时/API 不可达 → Disabled，调用方
// 降级为规则/模板模式，主流程零影响。

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// LLMClient LLM sidecar 客户端（常驻子进程，线程安全）。
type LLMClient struct {
	mu       sync.Mutex
	cmd      *exec.Cmd
	stdin    interface{ Write([]byte) (int, error) }
	scanner  *bufio.Scanner
	lines    chan string   // sidecar 输出行（reader goroutine 供给；修复阻塞读挂死）
	done     chan struct{} // Close 时关闭，解除 reader 阻塞
	ready    bool
	lastErr  string
	Disabled atomic.Bool // 降级标记（AUD-P2：读写均需原子/持锁）
	APIBase  string
	Model    string
	TimeoutSec int // 对话超时秒数（可配置，AI 增强页）
}

// DefaultLLMEnv 默认连接参数（配置文件 > 环境变量 > 本地 Ollama 默认值）。
type DefaultLLMEnv struct {
	APIBase string
	Model   string
	APIKey  string
}

func envOrDefault(envKey, def string) string {
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		return v
	}
	return def
}

// NewLLMClient 懒启动 sidecar（首次调用创建子进程；python 需在 PATH）。
// timeoutSec：对话超时秒数（<=0 = 90 默认），透传 sidecar（HTTP 上限 = Go 上限 - 15s 余量）。
func NewLLMClient(apiBase, model, apiKey string, timeoutSec int) (*LLMClient, error) {
	if strings.TrimSpace(apiBase) == "" {
		apiBase = envOrDefault("DSRA_LLM_API_BASE", "http://localhost:11434/v1")
	}
	if strings.TrimSpace(model) == "" {
		model = envOrDefault("DSRA_LLM_MODEL", "qwen2.5:7b")
	}
	if timeoutSec <= 0 {
		timeoutSec = 90
	}
	if timeoutSec < 15 {
		timeoutSec = 15
	}
	sidecarHTTPTimeout := timeoutSec - 10 // sidecar 内部 HTTP 超时留 10s 余量给管道往返
	script := ""
	for _, cand := range []string{
		filepath.Join("ai_llm", "sidecar.py"),                 // cwd = dsra-go（exe 形态）
		filepath.Join("..", "..", "ai_llm", "sidecar.py"),     // 测试 cwd = engines/llm → dsra-go
		filepath.Join("..", "ai_llm", "sidecar.py"),           // 备选
	} {
		if _, serr := os.Stat(cand); serr == nil {
			script = cand
			break
		}
	}
	if script == "" {
		return nil, fmt.Errorf("LLM sidecar 脚本不存在（ai_llm/sidecar.py）")
	}
	python := "python"
	if runtime.GOOS != "windows" {
		python = "python3"
	}
	cmd := exec.Command(python, script)
	cmd.Env = append(os.Environ(),
		"DSRA_LLM_API_BASE="+apiBase,
		"DSRA_LLM_MODEL="+model,
		"DSRA_LLM_API_KEY="+apiKey,
		fmt.Sprintf("DSRA_LLM_TIMEOUT=%d", sidecarHTTPTimeout),
		"PYTHONIOENCODING=utf-8")
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("LLM sidecar 启动失败: %w", err)
	}
	c := &LLMClient{
		cmd: cmd, stdin: stdinPipe, scanner: bufio.NewScanner(stdoutPipe),
		APIBase: apiBase, Model: model, TimeoutSec: timeoutSec,
	}
	c.scanner.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	// 修复 P2：同 NLP 客户端——reader goroutine 供行 + select 超时，挂起无输出
	// 时 Scan() 不再永久阻塞。
	c.done = make(chan struct{})
	c.lines = make(chan string, 16)
	go func() {
		defer close(c.lines)
		for c.scanner.Scan() {
			select {
			case c.lines <- c.scanner.Text():
			case <-c.done:
				return
			}
		}
	}()

	// ready 握手（sidecar 启动即输出 ready 行，无需加载模型——快）
	for {
		line, rerr := c.readLine(time.Duration(timeoutSec) * time.Second)
		if rerr != nil {
			c.Disabled.Store(true)
			c.lastErr = "sidecar 启动退出/超时"
			_ = cmd.Process.Kill()
			return c, fmt.Errorf("LLM sidecar 启动失败（%v）", rerr)
		}
		var ev struct {
			OK    bool   `json:"ok"`
			Event string `json:"event"`
			Error string `json:"error"`
		}
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		if ev.Event == "ready" && ev.OK {
			c.ready = true
			return c, nil
		}
		if ev.Error != "" {
			c.Disabled.Store(true)
			c.lastErr = ev.Error
			return c, fmt.Errorf("LLM sidecar 加载失败: %s", ev.Error)
		}
	}
}

// readLine 从 reader goroutine 取一行；超时/EOF 返回错误（调用方置 Disabled 降级）。
func (c *LLMClient) readLine(timeout time.Duration) (string, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case line, ok := <-c.lines:
			if !ok {
				return "", fmt.Errorf("sidecar 输出中断")
			}
			return line, nil
		case <-timer.C:
			return "", fmt.Errorf("sidecar 响应超时")
		}
	}
}

// Chat 单轮对话（system 可空）。失败返回 error（调用方降级）。
func (c *LLMClient) Chat(system, prompt string, maxTokens int) (string, error) {
	if c == nil || c.Disabled.Load() {
		return "", fmt.Errorf("LLM 不可用（降级）")
	}
	if maxTokens <= 0 {
		maxTokens = 512
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	req, _ := json.Marshal(map[string]any{
		"op": "chat", "system": system, "prompt": prompt, "max_tokens": maxTokens,
		"temperature": 0.3,
	})
	if _, err := c.stdin.Write(append(req, '\n')); err != nil {
		c.Disabled.Store(true)
		c.lastErr = err.Error()
		return "", err
	}
	for {
		line, rerr := c.readLine(time.Duration(c.TimeoutSec) * time.Second)
		if rerr != nil {
			c.Disabled.Store(true)
			c.lastErr = rerr.Error()
			return "", fmt.Errorf("LLM chat 失败: %w", rerr)
		}
		var resp struct {
			OK        bool   `json:"ok"`
			Text      string `json:"text"`
			Error     string `json:"error,omitempty"`
			Degraded  bool   `json:"degraded,omitempty"`
		}
		if json.Unmarshal([]byte(line), &resp) != nil {
			continue // 非 JSON 行跳过
		}
		if !resp.OK {
			return "", fmt.Errorf("%s", resp.Error)
		}
		return resp.Text, nil
	}
}

// ListModels 拉取 OpenAI 兼容端点的可用模型列表（GET {api_base}/models；
// 不启动 sidecar，直接 HTTP——供 AI 增强页“可选模型”下拉）。
func ListModels(apiBase, apiKey string, timeoutSec int) ([]string, error) {
	if strings.TrimSpace(apiBase) == "" {
		apiBase = envOrDefault("DSRA_LLM_API_BASE", "http://localhost:11434/v1")
	}
	apiBase = strings.TrimRight(apiBase, "/")
	req, _ := http.NewRequest("GET", apiBase+"/models", nil)
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	}
	if timeoutSec <= 0 {
		timeoutSec = 15
	}
	client := &http.Client{Timeout: time.Duration(timeoutSec) * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("模型列表获取失败（%s）: %v", apiBase, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("模型列表获取失败：HTTP %d（%s）", resp.StatusCode, truncateForLog(string(data), 120))
	}
	var parsed struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("模型列表解析失败（非 OpenAI 兼容响应）: %v", err)
	}
	ids := make([]string, 0, len(parsed.Data))
	for _, m := range parsed.Data {
		if strings.TrimSpace(m.ID) != "" {
			ids = append(ids, m.ID)
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("端点返回空模型列表（请确认服务已拉取/部署模型）")
	}
	sort.Strings(ids)
	return ids, nil
}

func truncateForLog(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// Ping 连通性测试（真实请求一次小生成）。
func (c *LLMClient) Ping() (bool, string, error) {
	text, err := c.Chat("You are a health checker.", "回复 OK", 8)
	if err != nil {
		return false, "", err
	}
	return true, strings.TrimSpace(text), nil
}

// Close 终止 sidecar（AUD-P1-13：shutdown→Kill→Wait 回收子进程防僵尸；
// close(done) 解除 reader goroutine 阻塞）。
func (c *LLMClient) Close() {
	if c == nil || c.cmd == nil || c.cmd.Process == nil {
		return
	}
	if c.done != nil {
		select {
		case <-c.done:
		default:
			close(c.done)
		}
	}
	if c.stdin != nil {
		_, _ = c.stdin.Write([]byte(`{"op":"shutdown"}` + "\n"))
	}
	time.Sleep(200 * time.Millisecond)
	_ = c.cmd.Process.Kill()
	go func() { _ = c.cmd.Wait() }() // 回收子进程，防僵尸
}
