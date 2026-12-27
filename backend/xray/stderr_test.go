package xray

import (
	"strings"
	"testing"
	"time"
)

func collectStderr() (*stderrWriter, *[]string) {
	var lines []string
	w := newStderrWriter(func(line string) { lines = append(lines, line) })
	return w, &lines
}

func TestStderrWriterSplitsLinesAcrossWrites(t *testing.T) {
	w, lines := collectStderr()

	for _, part := range []string{"panic: bo", "om\n\ngoroutine 1 [running]:\nmain.main()", "\n\tmain.go:5"} {
		if _, err := w.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	w.Flush()

	want := []string{"panic: boom", "goroutine 1 [running]:", "main.main()", "\tmain.go:5"}
	if strings.Join(*lines, "|") != strings.Join(want, "|") {
		t.Fatalf("lines = %q, want %q", *lines, want)
	}
}

func TestStderrWriterTruncatesLongLines(t *testing.T) {
	w, lines := collectStderr()

	long := strings.Repeat("x", maxStderrLine+100)
	_, _ = w.Write([]byte(long[:maxStderrLine-10]))
	_, _ = w.Write([]byte(long[maxStderrLine-10:] + "\nnext\n"))

	if len(*lines) != 2 {
		t.Fatalf("got %d lines, want 2", len(*lines))
	}
	if !strings.HasSuffix((*lines)[0], " [truncated]") || len((*lines)[0]) != maxStderrLine+len(" [truncated]") {
		t.Fatalf("first line not truncated to the cap: len %d", len((*lines)[0]))
	}
	if (*lines)[1] != "next" {
		t.Fatalf("second line = %q, want next", (*lines)[1])
	}
}

func TestStderrWriterCapsLinesPerWindow(t *testing.T) {
	w, lines := collectStderr()
	now := time.Unix(1000, 0)
	w.now = func() time.Time { return now }

	_, _ = w.Write([]byte(strings.Repeat("line\n", stderrLinesPerWindow+50)))
	if len(*lines) != stderrLinesPerWindow {
		t.Fatalf("got %d lines in one window, want %d", len(*lines), stderrLinesPerWindow)
	}

	now = now.Add(stderrWindow)
	_, _ = w.Write([]byte("after\n"))
	got := (*lines)[stderrLinesPerWindow:]
	if len(got) != 2 || got[0] != "[50 more stderr lines suppressed]" || got[1] != "after" {
		t.Fatalf("lines after the window = %q", got)
	}
}

func TestStderrWriterFlushReportsSuppressed(t *testing.T) {
	w, lines := collectStderr()
	w.now = func() time.Time { return time.Unix(1000, 0) }

	_, _ = w.Write([]byte(strings.Repeat("line\n", stderrLinesPerWindow+3)))
	w.Flush()

	if last := (*lines)[len(*lines)-1]; last != "[3 more stderr lines suppressed]" {
		t.Fatalf("last line = %q", last)
	}
}

func TestStderrWriterDropsHandshakeNoise(t *testing.T) {
	w, lines := collectStderr()
	w.now = func() time.Time { return time.Unix(1000, 0) }

	noise := "2026/12/27 08:27:35.212431 http: TLS handshake error from 192.0.2.1:44400: EOF\n"
	_, _ = w.Write([]byte(strings.Repeat(noise, stderrLinesPerWindow+50) + "panic: boom\n"))
	w.Flush()

	if len(*lines) != 1 || (*lines)[0] != "panic: boom" {
		t.Fatalf("lines = %q, want only the panic", *lines)
	}
}
