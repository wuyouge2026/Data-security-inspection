package llm

// http.go —— LLM 直连 HTTP（M1 优化：绕过 sidecar 串行瓶颈）。
//
// 背景：LLM 本身是 HTTP 服务（Ollama/vLLM/云端），原经 Python sidecar 中转
// 导致请求串行（91 条改写 × 5.8s ≈ 9 分钟）。Go 直接并发 HTTP 调用后
// 91 条 / 6 并发 ≈ 1.5 分钟。sidecar 保留用于连通性测试（TestLLMConnection）。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// HTTPChat 单轮对话直连（OpenAI 兼容 /chat/completions；线程安全，可并发）。
func HTTPChat(ctx context.Context, apiBase, model, apiKey, system, prompt string, maxTokens, timeoutSec int) (string, error) {
	if strings.TrimSpace(apiBase) == "" {
		apiBase = "http://localhost:11434/v1"
	}
	if strings.TrimSpace(model) == "" {
		model = "qwen2.5:7b"
	}
	if maxTokens <= 0 {
		maxTokens = 512
	}
	if timeoutSec <= 0 {
		timeoutSec = 90
	}
	body := map[string]any{
		"model": model,
		"messages": messageSlice(system, prompt),
		"max_tokens": maxTokens,
		"temperature": 0.3,
		"stream": false,
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(apiBase, "/")+"/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	}
	client := &http.Client{Timeout: time.Duration(timeoutSec) * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("LLM 服务不可达（%s）: %v", apiBase, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateForLog(string(data), 160))
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return "", fmt.Errorf("响应解析失败（非 OpenAI 兼容）: %v", err)
	}
	if len(parsed.Choices) == 0 {
		return "", fmt.Errorf("响应缺少 choices")
	}
	return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
}

func messageSlice(system, prompt string) []map[string]string {
	msgs := []map[string]string{}
	if strings.TrimSpace(system) != "" {
		msgs = append(msgs, map[string]string{"role": "system", "content": system})
	}
	msgs = append(msgs, map[string]string{"role": "user", "content": prompt})
	return msgs
}
