//go:build !windows

package xray

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pasarguard/node/pkg/logstream"
)

// An xray that dies at runtime used to leave only "exit status N" behind,
// because its stderr (where Go writes panics) was discarded.
func TestCoreRecordsStderrWhenXrayCrashes(t *testing.T) {
	dir := t.TempDir()
	executable := filepath.Join(dir, "xray")
	script := "#!/bin/sh\ncat >/dev/null\necho 'panic: runtime error: boom' >&2\necho 'goroutine 1 [running]:' >&2\nexit 2\n"
	if err := os.WriteFile(executable, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	core := &Core{
		executablePath: executable,
		assetsPath:     dir,
		configPath:     dir,
		logs:           logstream.NewBuffer(100),
		logPhase:       logPhaseRuntime,
		startupLogSize: 200,
		runtimeLogs:    newStartupLogRing(20),
	}
	t.Cleanup(core.Stop)

	cfg, err := NewConfig(`{"inbounds":[]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := core.logs.Subscribe(ctx)

	if err := core.Start(cfg, false); err != nil {
		t.Fatal(err)
	}

	var lines []string
	timeout := time.After(10 * time.Second)
	for {
		select {
		case line := <-stream:
			lines = append(lines, line)
			if !strings.Contains(line, "xray process exited unexpectedly") {
				continue
			}
			joined := strings.Join(lines, "\n")
			if !strings.Contains(joined, "panic: runtime error: boom") || !strings.Contains(joined, "goroutine 1 [running]:") {
				t.Fatalf("stderr missing before the exit message:\n%s", joined)
			}
			if !strings.Contains(line, "exit status 2") {
				t.Fatalf("exit message = %q", line)
			}
			for _, line := range lines {
				if _, err := time.Parse(logstream.TimeFormat, line[:min(len(line), len(logstream.TimeFormat))]); err != nil {
					t.Errorf("no timestamp: %q", line)
				}
			}
			return
		case <-timeout:
			t.Fatalf("no exit message; got:\n%s", strings.Join(lines, "\n"))
		}
	}
}

// With debug off the node log stays free of Xray's stderr until Xray crashes.
func TestCoreLogsOnlyCrashOutputToNodeLog(t *testing.T) {
	dir := t.TempDir()
	executable := filepath.Join(dir, "xray")
	script := "#!/bin/sh\ncat >/dev/null\necho 'ordinary warning' >&2\necho 'panic: boom' >&2\necho 'goroutine 1 [running]:' >&2\nexit 2\n"
	if err := os.WriteFile(executable, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	core := &Core{
		executablePath: executable,
		assetsPath:     dir,
		configPath:     dir,
		logs:           logstream.NewBuffer(100),
		logPhase:       logPhaseRuntime,
		startupLogSize: 200,
		runtimeLogs:    newStartupLogRing(20),
	}

	cfg, err := NewConfig(`{"inbounds":[]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := core.logs.Subscribe(ctx)

	var nodeLog bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&nodeLog)
	t.Cleanup(func() { log.SetOutput(previous) })

	if err := core.Start(cfg, false); err != nil {
		t.Fatal(err)
	}

	var lines []string
	timeout := time.After(10 * time.Second)
	for exited := false; !exited; {
		select {
		case line := <-stream:
			lines = append(lines, line)
			exited = strings.Contains(line, "xray process exited unexpectedly")
		case <-timeout:
			t.Fatalf("no exit message; got:\n%s", strings.Join(lines, "\n"))
		}
	}
	core.Stop()
	log.SetOutput(previous)

	if !strings.Contains(strings.Join(lines, "\n"), "ordinary warning") {
		t.Fatalf("log stream lost a stderr line: %q", lines)
	}
	got := nodeLog.String()
	if strings.Contains(got, "ordinary warning") {
		t.Fatalf("node log has non-crash stderr:\n%s", got)
	}
	for _, want := range []string{"xray stderr: panic: boom", "xray stderr: goroutine 1 [running]:"} {
		if !strings.Contains(got, want) {
			t.Fatalf("node log misses %q:\n%s", want, got)
		}
	}
}

// A stalled log file used to block the pipe readers, so Xray blocked on its next write to stdout
// or stderr and Stop waited behind the stuck write. The error log here is a FIFO nobody reads.
func TestCoreKeepsRunningWhenTheLogFileStalls(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "error.log")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(dir, "xray")
	// About 300 KB of output, far more than a pipe or FIFO buffer holds
	script := "#!/bin/sh\ncat >/dev/null\nseq 1 30000 | sed 's/^/xray output line /'\necho 'panic: boom' >&2\nexit 2\n"
	if err := os.WriteFile(executable, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	core := &Core{
		executablePath: executable,
		assetsPath:     dir,
		configPath:     dir,
		logs:           logstream.NewBuffer(100),
		logPhase:       logPhaseRuntime,
		startupLogSize: 200,
		runtimeLogs:    newStartupLogRing(20),
	}

	cfg, err := NewConfig(`{"log":{"error":"`+fifo+`"},"inbounds":[]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := core.logs.Subscribe(ctx)

	if err := core.Start(cfg, false); err != nil {
		t.Fatal(err)
	}

	timeout := time.After(15 * time.Second)
	for exited := false; !exited; {
		select {
		case line := <-stream:
			exited = strings.Contains(line, "xray process exited unexpectedly: exit status 2")
		case <-timeout:
			t.Fatal("xray did not finish while its log file was stalled")
		}
	}

	stopped := make(chan struct{})
	go func() {
		core.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop waited behind the stalled log write")
	}
}
