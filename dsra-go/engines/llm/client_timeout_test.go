package llm

// client_timeout_test.go —— 回归：LLM sidecar 挂起无输出时 Chat 必须被超时打断
// （降级）；修复前 Scan() 永久阻塞、超时永不触发。

import (
	"strings"
	"time"
	"testing"
)

type stubLLMWriter struct{ n int }

func (w *stubLLMWriter) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }

func TestLLMReadLineTimeout(t *testing.T) {
	c := &LLMClient{done: make(chan struct{}), lines: make(chan string, 4)}
	if _, err := c.readLine(60 * time.Millisecond); err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("hung sidecar must time out, got: %v", err)
	}
}

func TestLLMChatHangTimesOutAndDisables(t *testing.T) {
	c := &LLMClient{
		done: make(chan struct{}), lines: make(chan string, 4),
		stdin: &stubLLMWriter{}, TimeoutSec: 1, // 最小可配置值
	}
	if _, err := c.Chat("system", "prompt", 64); err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("hung sidecar must degrade with timeout, got: %v", err)
	}
	if !c.Disabled.Load() {
		t.Fatal("client must be disabled after timeout")
	}
}
