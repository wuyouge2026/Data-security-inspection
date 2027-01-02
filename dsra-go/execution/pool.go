// Package execution 提供任务编排：goroutine 工作池 + context 取消 + panic 隔离
// （开发方案 2.4：以 goroutine 池替代 Python 版子进程池——Go 静态编译无 C 扩展
// 崩溃面，recover + context 即达同等目标）。
package execution

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"
	"time"
)

// TaskState 任务状态
type TaskState string

const (
	TaskQueued   TaskState = "queued"
	TaskRunning  TaskState = "running"
	TaskDone     TaskState = "done"
	TaskFailed   TaskState = "failed"
	TaskCanceled TaskState = "canceled"
)

// Event 任务事件（经 services 层转发 Wails Events 给前端）
type Event struct {
	TaskID  string    `json:"task_id"`
	State   TaskState `json:"state"`
	Percent int       `json:"percent,omitempty"`
	Message string    `json:"message,omitempty"`
	Error   string    `json:"error,omitempty"`
}

// TaskFn 任务函数。progress 上报进度（0-100）；ctx 取消时应尽快返回 context.Canceled。
type TaskFn func(ctx context.Context, progress func(percent int, message string)) error

// task 内部队列项
type task struct {
	id      string
	fn      TaskFn
	ctx     context.Context
	cancel  context.CancelFunc
	emit    func(Event)
}

// Orchestrator 有界并发任务编排器。
type Orchestrator struct {
	sem     chan struct{}
	mu      sync.Mutex
	wg      sync.WaitGroup
	tasks   map[string]*task
	closed  bool
}

// NewOrchestrator 构造，maxConcurrent 为最大并发任务数（有界并发）。
func NewOrchestrator(maxConcurrent int) *Orchestrator {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	return &Orchestrator{
		sem:   make(chan struct{}, maxConcurrent),
		tasks: make(map[string]*task),
	}
}

// Submit 提交任务：立即入队（占用信号量后执行）。emit 每次状态变化被调用。
// 任务 ID 由调用方保证唯一（重复 ID 返回错误）。
func (o *Orchestrator) Submit(id string, fn TaskFn, emit func(Event)) error {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return fmt.Errorf("orchestrator closed")
	}
	if _, exists := o.tasks[id]; exists {
		o.mu.Unlock()
		return fmt.Errorf("task %q already submitted", id)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &task{id: id, fn: fn, ctx: ctx, cancel: cancel, emit: emit}
	o.tasks[id] = t
	o.mu.Unlock()

	if emit != nil {
		emit(Event{TaskID: id, State: TaskQueued})
	}

	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		select {
		case o.sem <- struct{}{}: // 有界并发
		case <-ctx.Done():
			o.finish(t, TaskCanceled, "canceled before start")
			return
		}
		defer func() { <-o.sem }()

		o.mu.Lock()
		_, stillQueued := o.tasks[id]
		o.mu.Unlock()
		if !stillQueued {
			o.finish(t, TaskCanceled, "canceled before start")
			return
		}

		if emit != nil {
			emit(Event{TaskID: id, State: TaskRunning})
		}
		progress := func(percent int, message string) {
			if emit != nil {
				emit(Event{TaskID: id, State: TaskRunning, Percent: percent, Message: message})
			}
		}
		err := o.safeRun(t.ctx, id, t.fn, progress)
		if err != nil {
			if ctx.Err() != nil {
				o.finish(t, TaskCanceled, context.Canceled.Error())
			} else {
				o.finish(t, TaskFailed, err.Error())
			}
			return
		}
		// AUD-P2-11：任务忽略 ctx 正常返回 nil 时，若已被取消则终态按取消处理
		// （避免前端看到“完成”而非“取消”）。
		if ctx.Err() != nil {
			o.finish(t, TaskCanceled, context.Canceled.Error())
			return
		}
		o.finish(t, TaskDone, "")
	}()
	return nil
}

// safeRun panic 隔离：引擎崩溃转化为任务失败而非拖垮进程；
// AUD-P2-11：recover 范围扩到 progress/emit 回调（第三方 emit panic 击穿任务 goroutine）。
func (o *Orchestrator) safeRun(ctx context.Context, id string, fn TaskFn, progress func(int, string)) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("task %q panic: %v\n%s", id, r, debug.Stack())
		}
	}()
	return fn(ctx, func(percent int, message string) {
		defer func() { _ = recover() }() // AUD-P2-11：progress 回调 panic 不击穿任务 goroutine
		progress(percent, message)
	})
}

// finish 清理任务并发布终态（emit panic 隔离，AUD-P2-11）。
func (o *Orchestrator) finish(t *task, state TaskState, errMsg string) {
	o.mu.Lock()
	delete(o.tasks, t.id)
	o.mu.Unlock()
	t.cancel()
	if t.emit != nil {
		defer func() { _ = recover() }()
		t.emit(Event{TaskID: t.id, State: state, Error: errMsg})
	}
}

// Cancel 取消指定任务（排队中或运行中）。
func (o *Orchestrator) Cancel(id string) bool {
	o.mu.Lock()
	t, ok := o.tasks[id]
	o.mu.Unlock()
	if !ok {
		return false
	}
	t.cancel()
	return true
}

// Close 关闭编排器（等待运行中任务结束，超时宽限后返回不挂死；AUD-P2-11）。
func (o *Orchestrator) Close() {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return
	}
	o.closed = true
	ids := make([]string, 0, len(o.tasks))
	for id := range o.tasks {
		ids = append(ids, id)
	}
	for _, id := range ids {
		o.tasks[id].cancel()
	}
	o.mu.Unlock()
	done := make(chan struct{})
	go func() {
		o.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		// 宽限期超时：放弃等待（任务 goroutine 自行结束后由 finish 兜底）
	}
}
