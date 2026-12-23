package xray

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// logPumpSize is how many Xray output lines can wait for the log writer.
	logPumpSize = 4096
	// logPumpDrainTimeout bounds how long a finished process waits for its queued lines.
	logPumpDrainTimeout = time.Second
)

type pumpedLine struct {
	text   string
	stderr bool
	// startup is the log phase when the line was read: it decides which tail the line goes to
	startup bool
}

// logPump moves Xray's output lines from the pipe readers to the log sinks (log files, the
// panel log stream, the startup and runtime tails). The readers only queue lines and never
// wait: the sinks write files synchronously, and a reader stuck behind a stalled disk would
// stop draining its pipe, so Xray would block on its next write to stdout or stderr. When
// the queue is full, lines are dropped and counted, and the count is logged before the next
// line that gets through.
type logPump struct {
	lines   chan pumpedLine
	done    chan struct{}
	dropped atomic.Int64
	emit    func(pumpedLine)

	closeMu sync.RWMutex
	closed  bool
}

func newLogPump(size int, emit func(pumpedLine)) *logPump {
	p := &logPump{
		lines: make(chan pumpedLine, size),
		done:  make(chan struct{}),
		emit:  emit,
	}
	go p.run()
	return p
}

// push queues a line without blocking. After close it drops the line.
func (p *logPump) push(line pumpedLine) {
	p.closeMu.RLock()
	defer p.closeMu.RUnlock()
	if p.closed {
		return
	}
	select {
	case p.lines <- line:
	default:
		p.dropped.Add(1)
	}
}

func (p *logPump) run() {
	defer close(p.done)
	for line := range p.lines {
		p.reportDropped()
		p.emit(line)
	}
	p.reportDropped()
}

func (p *logPump) reportDropped() {
	if n := p.dropped.Swap(0); n > 0 {
		p.emit(pumpedLine{text: fmt.Sprintf("[%d xray log lines dropped: the log writer fell behind]", n)})
	}
}

// closeAndWait stops accepting lines and waits up to timeout for the queued ones to be
// written. It reports whether the queue drained in time. Safe to call more than once.
func (p *logPump) closeAndWait(timeout time.Duration) bool {
	p.closeMu.Lock()
	if !p.closed {
		p.closed = true
		close(p.lines)
	}
	p.closeMu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.done:
		return true
	case <-timer.C:
		return false
	}
}
