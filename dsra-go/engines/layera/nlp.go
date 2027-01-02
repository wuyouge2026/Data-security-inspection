package layera

// nlp.go —— ML/NER 语义检测（WP10 后续扩展落地；INV-1 可降级）：
//
//	架构：Python sidecar 常驻进程（ai_nlp/sidecar.py，加载 chinese-roberta-wwm-ext，
//	stdio NDJSON 协议）+ Go NLPClient（生命周期管理/超时/降级）。
//	用途（AC）：
//	  ① 规则命中候选的语义置信度二次判定（降噪：testdata 锚点高分 → 标记疑似测试数据）；
//	  ② 未知字段/文本的语义归类（语义发现：phone/idcard/bankcard/name/address/email/secret）。
//	降级红线（INV-1/INV-4）：sidecar 启动失败/超时 → NLP 置不可用，扫描保持纯规则
//	原判定，主流程零影响。

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// NLPClient RoBERTa sidecar 客户端（常驻子进程，线程安全）。
type NLPClient struct {
	mu       sync.Mutex
	cmd      *exec.Cmd
	stdin    interface{ Write([]byte) (int, error) }
	scanner  *bufio.Scanner
	lines    chan string  // sidecar 输出行（reader goroutine 供给；修复阻塞读挂死）
	done     chan struct{} // Close 时关闭，解除 reader 阻塞
	closed   bool          // AUD-P1-13：Close 幂等标记
	ready    bool
	lastErr  string
	Disabled atomic.Bool // 降级标记（AUD-P2：读写均需原子/持锁）（启动失败/连续超时后置位）
}

// 请求空闲超时（单次响应等待；挂起无输出时 select 可被定时器打断）。
var (
	nlpIdleSemantic = 30 * time.Second
	nlpIdleRisk     = 60 * time.Second
	nlpIdleMatch    = 90 * time.Second
)

// readLine 从 reader goroutine 取一行；超时/EOF 返回错误（调用方置 Disabled 降级）。
func (c *NLPClient) readLine(timeout time.Duration) (string, error) {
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

// NLPDefaultModelDir 默认模型目录（dsra_software/chinese-roberta-wwm-ext）。
func NLPDefaultModelDir() string {
	// exe 相对路径优先（交付形态），其次开发路径
	for _, cand := range []string{
		os.Getenv("DSRA_NLP_MODEL"),
		filepath.Join("..", "..", "..", "chinese-roberta-wwm-ext"), // engines/layera → dsra_software
		filepath.Join("..", "..", "chinese-roberta-wwm-ext"),       // 交付形态 exe 旁
		filepath.Join("..", "chinese-roberta-wwm-ext"),
		"chinese-roberta-wwm-ext",
	} {
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return cand
		}
	}
	return ""
}

// NewNLPClient 懒启动 sidecar（首次调用时进程创建；python 需在 PATH）。
func NewNLPClient(modelDir string) (*NLPClient, error) {
	modelDir = strings.TrimSpace(modelDir)
	if modelDir == "" {
		return nil, fmt.Errorf("NLP 模型目录未找到")
	}
	script := ""
	for _, cand := range []string{
		filepath.Join("ai_nlp", "sidecar.py"),             // cwd = dsra-go（exe 形态）
		filepath.Join("..", "..", "ai_nlp", "sidecar.py"), // 测试 cwd = engines/layera → dsra-go/ai_nlp
	} {
		if _, serr := os.Stat(cand); serr == nil {
			script = cand
			break
		}
	}
	// AUD-P2-25：模型目录同级候选仅限默认模型目录（随应用分发的固定布局）——
	// 自定义模型目录可携带任意 sidecar.py，不得注入脚本路径（模型包投毒面）。
	if script == "" && isDefaultModelDir(modelDir) {
		cand := filepath.Join(modelDir, "..", "ai_nlp", "sidecar.py")
		if _, serr := os.Stat(cand); serr == nil {
			script = cand
		}
	}
	if script == "" {
		return nil, fmt.Errorf("sidecar 脚本不存在（ai_nlp/sidecar.py）")
	}
	python := "python"
	if runtime.GOOS != "windows" {
		python = "python3"
	}
	cmd := exec.Command(python, script)
	cmd.Env = append(os.Environ(), "DSRA_NLP_MODEL="+modelDir, "PYTHONIOENCODING=utf-8")
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr // 模型加载进度走 stderr（不污染 NDJSON）
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("sidecar 启动失败（检查 python/transformers 环境）: %w", err)
	}
	c := &NLPClient{cmd: cmd, stdin: stdinPipe, scanner: bufio.NewScanner(stdoutPipe)}
	c.scanner.Buffer(make([]byte, 0, 256*1024), 8*1024*1024)
	// 修复 P2：deadline 只在 Scan 之间检查，sidecar 挂起无输出时 Scan() 永久阻塞、
	// 超时永不触发（曾致评定挂死）。改为 reader goroutine 供行 + select 超时。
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

	// 等待 ready 事件（模型加载约 24s，超时 120s）
	for {
		line, rerr := c.readLine(120 * time.Second)
		if rerr != nil {
			c.Disabled.Store(true)
			c.lastErr = "sidecar 启动中退出/超时"
			_ = cmd.Process.Kill()
			go func() { _ = cmd.Wait() }() // AUD-P1-13：回收子进程防僵尸
			return c, fmt.Errorf("sidecar 启动失败（%v）", rerr)
		}
		var ev struct {
			OK    bool   `json:"ok"`
			Event string `json:"event"`
			Error string `json:"error,omitempty"`
		}
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		if ev.Event == "ready" {
			c.ready = true
			return c, nil
		}
		if !ev.OK && ev.Error != "" {
			c.Disabled.Store(true)
			c.lastErr = ev.Error
			_ = cmd.Process.Kill()
			go func() { _ = cmd.Wait() }() // AUD-P1-13：回收子进程防僵尸
			return c, fmt.Errorf("sidecar 加载失败: %s", ev.Error)
		}
	}
}

// isDefaultModelDir 判断是否为随应用分发的默认模型目录（AUD-P2-25：
// 仅默认布局允许从模型目录同级解析 sidecar 脚本，自定义目录不可信）。
func isDefaultModelDir(modelDir string) bool {
	def := NLPDefaultModelDir()
	if def == "" {
		return false
	}
	absM, err1 := filepath.Abs(modelDir)
	absD, err2 := filepath.Abs(def)
	if err1 != nil || err2 != nil {
		return false
	}
	return filepath.Clean(absM) == filepath.Clean(absD)
}

// SemanticScore 批量语义打分（单请求含全部文本，减少往返）。
func (c *NLPClient) SemanticScore(texts []string) ([]NLPScore, error) {
	if c == nil || c.Disabled.Load() {
		return nil, fmt.Errorf("NLP 不可用（降级）")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	req, _ := json.Marshal(map[string]any{"op": "semantic_score", "texts": texts})
	if _, err := c.stdin.Write(append(req, '\n')); err != nil {
		c.Disabled.Store(true)
		c.lastErr = err.Error()
		return nil, err
	}
	for {
		line, rerr := c.readLine(nlpIdleSemantic)
		if rerr != nil {
			c.Disabled.Store(true)
			c.lastErr = rerr.Error()
			return nil, fmt.Errorf("语义打分失败: %w", rerr)
		}
		var resp struct {
			OK      bool      `json:"ok"`
			Results []NLPScore `json:"results"`
			Error   string    `json:"error,omitempty"`
		}
		if json.Unmarshal([]byte(line), &resp) != nil {
			continue // 非 JSON 行（进度输出）跳过
		}
		if !resp.OK {
			return nil, fmt.Errorf("语义打分失败: %s", resp.Error)
		}
		return resp.Results, nil
	}
}

// RiskAssessment 风险评定单条结果（NLP 语义锚点相似度判定）。
type RiskAssessment struct {
	Text             string             `json:"text"`
	Hazard           int                `json:"hazard"`           // 1-5
	Likelihood       int                `json:"likelihood"`       // 1-3
	HazardBest       string             `json:"hazard_best"`       // h5~h1
	LikelihoodBest   string             `json:"likelihood_best"`   // l3~l1
	HazardScores     map[string]float64 `json:"hazard_scores"`
	LikelihoodScores map[string]float64 `json:"likelihood_scores"`
}

// RiskAssess 批量风险评定（risk_assess op：风险语义锚点相似度 → 危害/可能性）。
func (c *NLPClient) RiskAssess(texts []string) ([]RiskAssessment, error) {
	if c == nil || c.Disabled.Load() {
		return nil, fmt.Errorf("NLP 不可用（降级）")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	req, _ := json.Marshal(map[string]any{"op": "risk_assess", "texts": texts})
	if _, err := c.stdin.Write(append(req, '\n')); err != nil {
		c.Disabled.Store(true)
		c.lastErr = err.Error()
		return nil, err
	}
	for {
		line, rerr := c.readLine(nlpIdleRisk)
		if rerr != nil {
			c.Disabled.Store(true)
			c.lastErr = rerr.Error()
			return nil, fmt.Errorf("风险评定失败: %w", rerr)
		}
		var resp struct {
			OK      bool             `json:"ok"`
			Results []RiskAssessment `json:"results"`
			Error   string           `json:"error,omitempty"`
		}
		if json.Unmarshal([]byte(line), &resp) != nil {
			continue // 非 JSON 行跳过
		}
		if !resp.OK {
			return nil, fmt.Errorf("风险评定失败: %s", resp.Error)
		}
		return resp.Results, nil
	}
}

// RiskSourceMatch 风险源语义匹配单条结果（动态锚点）。
type RiskSourceMatch struct {
	Label string  `json:"label"`
	Score float64 `json:"score"`
}

// MatchResult 单条文本的匹配结果。
type MatchResult struct {
	Text    string            `json:"text"`
	Matches []RiskSourceMatch `json:"matches"`
}

// SimilarityMatchInput 动态锚点语义匹配请求（T6 风险源匹配 / N1 佐证校验通用）。
type SimilarityMatchInput struct {
	Texts   []string            `json:"texts"`
	Anchors map[string][]string `json:"anchors"`
	TopK    int                 `json:"top_k,omitempty"`
}

// SimilarityMatch 动态锚点语义匹配（similarity_match op；NLP 不可用返回 error 由调用方降级）。
func (c *NLPClient) SimilarityMatch(in SimilarityMatchInput) ([]MatchResult, error) {
	if c == nil || c.Disabled.Load() {
		return nil, fmt.Errorf("NLP 不可用（降级）")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	req, _ := json.Marshal(map[string]any{"op": "similarity_match", "texts": in.Texts,
		"anchors": in.Anchors, "top_k": in.TopK})
	if _, err := c.stdin.Write(append(req, byte(10))); err != nil {
		c.Disabled.Store(true)
		c.lastErr = err.Error()
		return nil, err
	}
	for {
		line, rerr := c.readLine(nlpIdleMatch)
		if rerr != nil {
			c.Disabled.Store(true)
			c.lastErr = rerr.Error()
			return nil, fmt.Errorf("语义匹配失败: %w", rerr)
		}
		var resp struct {
			OK      bool          `json:"ok"`
			Results []MatchResult `json:"results"`
			Error   string        `json:"error,omitempty"`
		}
		if json.Unmarshal([]byte(line), &resp) != nil {
			continue
		}
		if !resp.OK {
			return nil, fmt.Errorf("语义匹配失败: %s", resp.Error)
		}
		return resp.Results, nil
	}
}

// Close 终止 sidecar（AUD-P1-13：持锁串行化与在途写；shutdown→Kill→Wait 回收，
// 关闭 done 解除 reader goroutine 阻塞，防止僵尸进程与管道写竞态）。
func (c *NLPClient) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.cmd == nil {
		return
	}
	c.closed = true
	if c.stdin != nil {
		_, _ = c.stdin.Write([]byte(`{"op":"shutdown"}` + "\n"))
	}
	if c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
	go func() { _ = c.cmd.Wait() }() // 回收子进程，防僵尸
	if c.done != nil {
		close(c.done)
	}
}

// NLPScore 单条语义打分结果。
type NLPScore struct {
	Text   string            `json:"text"`
	Best   string            `json:"best"`   // phone|idcard|bankcard|name|address|email|secret|testdata|irrelevant
	Score  float64           `json:"score"`  // 余弦相似度 0-1
	Scores map[string]float64 `json:"scores"`
}

// SemanticVerdict 语义判定（降噪语义：testdata 高分 → 疑似测试数据）。
type SemanticVerdict struct {
	Label     string  `json:"ml_label,omitempty"`
	Confidence float64 `json:"ml_confidence,omitempty"`
	Suspect   bool    `json:"ml_suspect,omitempty"` // 疑似测试数据/无关文本（降噪标记）
}
