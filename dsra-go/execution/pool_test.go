package execution

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

func collector() (*[]Event, *sync.Mutex, func(Event)) {
	var mu sync.Mutex
	var events []Event
	return &events, &mu, func(e Event) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}
}

func waitState(events *[]Event, mu *sync.Mutex, state TaskState, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		mu.Lock()
		for _, e := range *events {
			if e.State == state {
				mu.Unlock()
				return true
			}
		}
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// TestOrchestratorSuccess 有界并发 + 进度上报 + 完成事件。
func TestOrchestratorSuccess(t *testing.T) {
	events, mu, emit := collector()
	o := NewOrchestrator(2)
	defer o.Close()
	err := o.Submit("t1", func(ctx context.Context, progress func(int, string)) error {
		progress(50, "halfway")
		return nil
	}, emit)
	if err != nil {
		t.Fatal(err)
	}
	if !waitState(events, mu, TaskDone, 2*time.Second) {
		t.Fatalf("no done event: %+v", *events)
	}
	mu.Lock()
	defer mu.Unlock()
	sawProgress := false
	for _, e := range *events {
		if e.Percent == 50 && e.Message == "halfway" {
			sawProgress = true
		}
	}
	if !sawProgress {
		t.Error("progress event missing")
	}
}

// TestOrchestratorPanicIsolation 引擎 panic 必须转化为任务失败而非拖垮进程。
func TestOrchestratorPanicIsolation(t *testing.T) {
	events, mu, emit := collector()
	o := NewOrchestrator(1)
	defer o.Close()
	_ = o.Submit("boom", func(context.Context, func(int, string)) error {
		panic("engine crashed")
	}, emit)
	if !waitState(events, mu, TaskFailed, 2*time.Second) {
		t.Fatalf("no failed event: %+v", *events)
	}
	// 编排器仍可接受新任务（隔离成功）
	_ = o.Submit("ok", func(context.Context, func(int, string)) error { return nil }, emit)
	if !waitState(events, mu, TaskDone, 2*time.Second) {
		t.Error("orchestrator unusable after panic")
	}
}

// TestOrchestratorCancel 取消运行中任务。
func TestOrchestratorCancel(t *testing.T) {
	events, mu, emit := collector()
	o := NewOrchestrator(1)
	defer o.Close()
	started := make(chan struct{})
	_ = o.Submit("slow", func(ctx context.Context, progress func(int, string)) error {
		close(started)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
			return nil
		}
	}, emit)
	<-started
	o.Cancel("slow")
	if !waitState(events, mu, TaskCanceled, 2*time.Second) {
		t.Fatalf("no canceled event: %+v", *events)
	}
	// 重复提交同 ID 报错
	o2 := NewOrchestrator(1)
	defer o2.Close()
	if err := o2.Submit("dup", func(context.Context, func(int, string)) error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	if err := o2.Submit("dup", func(context.Context, func(int, string)) error { return nil }, nil); err == nil {
		t.Error("duplicate id should error")
	}
}

// TestOrchestratorBoundedConcurrency 并发上限确实生效。
func TestOrchestratorBoundedConcurrency(t *testing.T) {
	var mu sync.Mutex
	running, peak := 0, 0
	o := NewOrchestrator(2)
	defer o.Close()
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		id := fmt.Sprintf("t%d", i)
		_ = o.Submit(id, func(context.Context, func(int, string)) error {
			mu.Lock()
			running++
			if running > peak {
				peak = running
			}
			mu.Unlock()
			time.Sleep(30 * time.Millisecond)
			mu.Lock()
			running--
			mu.Unlock()
			wg.Done()
			return nil
		}, nil)
	}
	wg.Wait()
	if peak > 2 {
		t.Errorf("peak concurrency = %d, want <= 2", peak)
	}
}
