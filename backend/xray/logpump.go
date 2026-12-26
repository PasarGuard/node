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
	// logPumpFlushDelay is how long a line can wait in a batch before it is flushed.
	logPumpFlushDelay = 100 * time.Millisecond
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
//
// emit may hold lines back to batch them: flush is called at most logPumpFlushDelay after the
// first of them, and before done closes. Xray prints line by line, so the queue is empty most
// of the time and flushing whenever it is would not batch anything.
type logPump struct {
	lines   chan pumpedLine
	done    chan struct{}
	dropped atomic.Int64
	emit    func(pumpedLine)
	flush   func() // nil if emit holds nothing back

	closeMu sync.RWMutex
	closed  bool
}

func newLogPump(size int, emit func(pumpedLine), flush func()) *logPump {
	p := &logPump{
		lines: make(chan pumpedLine, size),
		done:  make(chan struct{}),
		emit:  emit,
		flush: flush,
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
	if p.flush != nil {
		defer p.flush() // runs before done closes
	}

	timer := time.NewTimer(logPumpFlushDelay)
	timer.Stop()
	defer timer.Stop()
	pending := false
	for {
		select {
		case line, ok := <-p.lines:
			p.reportDropped()
			if !ok {
				return
			}
			p.emit(line)
			if p.flush != nil && !pending {
				pending = true
				timer.Reset(logPumpFlushDelay)
			}
		case <-timer.C:
			pending = false
			p.flush()
		}
	}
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
