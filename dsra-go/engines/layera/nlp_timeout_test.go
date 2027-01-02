package layera

// nlp_timeout_test.go —— 回归：sidecar 挂起无输出时请求必须被超时打断（降级），
// 输出 EOF 须明确报中断；修复前 Scan() 永久阻塞、超时永不触发（挂死）。

import (
	"strings"
	"testing"
	"time"
)

type stubNLPWriter struct{ n int }

func (w *stubNLPWriter) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }

func TestNLPReadLineTimeout(t *testing.T) {
	c := &NLPClient{done: make(chan struct{}), lines: make(chan string, 4)}
	if _, err := c.readLine(60 * time.Millisecond); err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("hung sidecar must time out, got: %v", err)
	}
}

func TestNLPReadLineEOF(t *testing.T) {
	c := &NLPClient{done: make(chan struct{}), lines: make(chan string, 4)}
	close(c.lines) // sidecar 退出 → reader 关闭通道
	if _, err := c.readLine(time.Second); err == nil || !strings.Contains(err.Error(), "中断") {
		t.Fatalf("dead sidecar must report EOF, got: %v", err)
	}
}

func TestSemanticScoreHangTimesOutAndDisables(t *testing.T) {
	old := nlpIdleSemantic
	nlpIdleSemantic = 80 * time.Millisecond
	defer func() { nlpIdleSemantic = old }()

	c := &NLPClient{done: make(chan struct{}), lines: make(chan string, 4), stdin: &stubNLPWriter{}}
	if _, err := c.SemanticScore([]string{"挂起测试"}); err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("hung sidecar must degrade with timeout, got: %v", err)
	}
	if !c.Disabled.Load() {
		t.Fatal("client must be disabled after timeout (后续请求直接降级)")
	}
}
