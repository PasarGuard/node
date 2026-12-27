package xray

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// maxStderrLine caps one stderr line; the rest of an oversized line is dropped.
	maxStderrLine = 16 * 1024
	// stderrLinesPerWindow caps how many stderr lines are logged per stderrWindow.
	// A Go panic prints the panic message and the failing goroutine first, so the
	// cap keeps the crash reason while a full goroutine dump cannot flood the logs.
	stderrLinesPerWindow = 200
	stderrWindow         = time.Second
)

// stderrWriter splits Xray's stderr into lines and hands each one to emit.
// It never blocks on anything but emit, and emit must not block either: when
// os/exec copies the child's stderr into a non-file writer, a slow writer
// stalls Xray as soon as the pipe buffer fills.
type stderrWriter struct {
	emit func(string)
	now  func() time.Time

	mu          sync.Mutex
	buf         []byte
	discarding  bool // inside an oversized line, dropping bytes up to the next newline
	windowStart time.Time
	windowLines int
	suppressed  int
}

func newStderrWriter(emit func(string)) *stderrWriter {
	return &stderrWriter{emit: emit, now: time.Now}
}

func (w *stderrWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
			p = p[i+1:]
		} else {
			p = nil
		}

		if !w.discarding {
			room := maxStderrLine - len(w.buf)
			if len(chunk) > room {
				w.buf = append(w.buf, chunk[:room]...)
				w.line(string(w.buf) + " [truncated]")
				w.buf = w.buf[:0]
				w.discarding = true
			} else {
				w.buf = append(w.buf, chunk...)
			}
		}

		if i >= 0 {
			if !w.discarding {
				w.line(string(w.buf))
			}
			w.buf = w.buf[:0]
			w.discarding = false
		}
	}
	return n, nil
}

// Flush emits a trailing line without a newline and reports suppressed lines.
// Call it after the process has been reaped.
func (w *stderrWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()

	if len(w.buf) > 0 && !w.discarding {
		w.line(string(w.buf))
	}
	w.buf = w.buf[:0]
	w.discarding = false
	w.reportSuppressed()
}

// isCrashOutput reports whether a stderr line starts the report of a Go panic or
// fatal runtime error. Everything Xray prints after it belongs to that report.
func isCrashOutput(line string) bool {
	return strings.HasPrefix(line, "panic: ") ||
		strings.HasPrefix(line, "fatal error: ") ||
		strings.HasPrefix(line, "unexpected fault address ")
}

// isStderrNoise reports whether a stderr line is about one client's connection.
// Go's HTTP server inside Xray prints these whatever Xray's log level is, and
// scanners can produce hundreds a second.
func isStderrNoise(line string) bool {
	return strings.Contains(line, " http: TLS handshake error from ")
}

func (w *stderrWriter) line(s string) {
	// Noise is dropped before the cap, so it cannot crowd out a crash report.
	if s == "" || isStderrNoise(s) {
		return
	}
	now := w.now()
	if now.Sub(w.windowStart) >= stderrWindow {
		w.reportSuppressed()
		w.windowStart = now
		w.windowLines = 0
	}
	if w.windowLines >= stderrLinesPerWindow {
		w.suppressed++
		return
	}
	w.windowLines++
	w.emit(s)
}

func (w *stderrWriter) reportSuppressed() {
	if w.suppressed == 0 {
		return
	}
	w.emit(fmt.Sprintf("[%d more stderr lines suppressed]", w.suppressed))
	w.suppressed = 0
}
