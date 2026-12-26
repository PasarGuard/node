package xray

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	nodeLogger "github.com/pasarguard/node/logger"
	"github.com/pasarguard/node/pkg/logstream"
)

func TestLogPumpKeepsOrder(t *testing.T) {
	var mu sync.Mutex
	var got []string
	pump := newLogPump(16, func(line pumpedLine) {
		mu.Lock()
		got = append(got, line.text)
		mu.Unlock()
	}, nil)

	for _, line := range []string{"a", "b", "c"} {
		pump.push(pumpedLine{text: line})
	}
	if !pump.closeAndWait(time.Second) {
		t.Fatal("pump did not drain")
	}

	if strings.Join(got, ",") != "a,b,c" {
		t.Fatalf("lines = %q", got)
	}
}

func TestLogPumpPushDoesNotBlockOnAStalledWriter(t *testing.T) {
	writing := make(chan struct{}, 1)
	release := make(chan struct{})
	var mu sync.Mutex
	var got []string
	pump := newLogPump(4, func(line pumpedLine) {
		select {
		case writing <- struct{}{}:
		default:
		}
		<-release
		mu.Lock()
		got = append(got, line.text)
		mu.Unlock()
	}, nil)

	// The writer takes the first line and stalls on it
	pump.push(pumpedLine{text: "first"})
	<-writing

	pushed := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			pump.push(pumpedLine{text: "line"})
		}
		close(pushed)
	}()
	select {
	case <-pushed:
	case <-time.After(2 * time.Second):
		t.Fatal("push blocked behind a stalled writer")
	}

	if pump.closeAndWait(50 * time.Millisecond) {
		t.Fatal("closeAndWait reported a drain while the writer was stalled")
	}
	close(release)
	<-pump.done

	// Four lines fit in the queue and the other 996 were dropped; the count comes before the next line
	want := []string{"first", "[996 xray log lines dropped: the log writer fell behind]", "line", "line", "line", "line"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("lines = %q", got)
	}
}

func TestLogPumpIgnoresLinesAfterClose(t *testing.T) {
	var got []string
	pump := newLogPump(4, func(line pumpedLine) { got = append(got, line.text) }, nil)
	pump.closeAndWait(time.Second)
	pump.push(pumpedLine{text: "late"})
	pump.closeAndWait(time.Second)

	if len(got) != 0 {
		t.Fatalf("lines = %q", got)
	}
}

// The pump of a stopped process can still be writing when the next Start resets the diagnostics.
// Its lines must not set the new process's startup failure or land in its runtime tail.
func TestPumpedLinesOfAnOldProcessAreIgnoredAfterRestart(t *testing.T) {
	failure := "2026/02/21 [Error] Failed to listen TCP on 127.0.0.1:443"
	core := &Core{logs: logstream.NewBuffer(10), runtimeLogs: newStartupLogRing(10)}

	start := func(generation uint64) {
		core.logGeneration.Store(generation)
		core.runtimeMu.Lock()
		core.runtimeLogs.reset()
		core.runtimeGeneration = generation
		core.runtimeMu.Unlock()
		core.enableStartupDiagnostics(10, generation)
	}

	start(1)
	start(2)
	core.writePumpedLine(nil, 1, pumpedLine{text: failure, startup: true})
	core.writePumpedLine(nil, 1, pumpedLine{text: "old runtime line"})

	if got := core.LatestStartupFailure(); got != "" {
		t.Fatalf("an old process set the startup failure: %q", got)
	}
	if tail := core.RuntimeLogTail(10); len(tail) != 0 {
		t.Fatalf("old lines reached the runtime tail: %q", tail)
	}

	core.writePumpedLine(nil, 2, pumpedLine{text: failure, startup: true})
	if got := core.LatestStartupFailure(); got != failure {
		t.Fatalf("startup failure = %q, want the current process's line", got)
	}
}

func newBatchedPump(t *testing.T) (pump *logPump, logger *nodeLogger.Logger, accessLog, errorLog string) {
	t.Helper()
	dir := t.TempDir()
	accessLog, errorLog = filepath.Join(dir, "access.log"), filepath.Join(dir, "error.log")
	logger = nodeLogger.New(false)
	if err := logger.SetLogFile(accessLog, errorLog); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	batch := newLogBatch(logger)
	pump = newLogPump(logPumpSize, func(line pumpedLine) { batch.add(line.text) }, batch.flush)
	t.Cleanup(func() { pump.closeAndWait(time.Second) })
	return pump, logger, accessLog, errorLog
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A quiet process must still get its last lines into the files, more than once.
func TestLogPumpFlushesBatchWhileOpen(t *testing.T) {
	pump, _, accessLog, errorLog := newBatchedPump(t)

	want := ""
	for range 2 {
		pump.push(pumpedLine{text: benchAccessLine})
		pump.push(pumpedLine{text: benchErrorLine})
		want += "x"
		deadline := time.Now().Add(5 * time.Second)
		for strings.Count(readLog(t, accessLog), benchAccessLine+"\n") != len(want) ||
			strings.Count(readLog(t, errorLog), benchErrorLine+"\n") != len(want) {
			if time.Now().After(deadline) {
				t.Fatalf("lines did not reach the files: access %q, error %q", readLog(t, accessLog), readLog(t, errorLog))
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

func TestLogPumpFlushesBatchOnClose(t *testing.T) {
	pump, _, accessLog, errorLog := newBatchedPump(t)
	pump.push(pumpedLine{text: "first"})
	pump.push(pumpedLine{text: benchAccessLine})
	pump.push(pumpedLine{text: ""})
	pump.push(pumpedLine{text: "last"})
	if !pump.closeAndWait(time.Second) {
		t.Fatal("pump did not drain")
	}

	if got, want := readLog(t, errorLog), "first\n\nlast\n"; got != want {
		t.Fatalf("error log = %q, want %q", got, want)
	}
	if got, want := readLog(t, accessLog), benchAccessLine+"\n"; got != want {
		t.Fatalf("access log = %q, want %q", got, want)
	}
}

func TestLogBatchWritesWhenFull(t *testing.T) {
	path := filepath.Join(t.TempDir(), "error.log")
	logger := nodeLogger.New(false)
	if err := logger.SetLogFile("", path); err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	batch := newLogBatch(logger)

	line := strings.Repeat("a", 1023) // 1 KiB with its newline
	for range logBatchSize/1024 - 1 {
		batch.add(line)
	}
	if got := readLog(t, path); got != "" {
		t.Fatalf("wrote %d bytes before the batch was full", len(got))
	}
	batch.add(line)
	if got := len(readLog(t, path)); got != logBatchSize {
		t.Fatalf("full batch wrote %d bytes, want %d", got, logBatchSize)
	}

	// A line longer than a whole batch goes out at once, after the lines before it.
	long := strings.Repeat("b", 3*logBatchSize)
	batch.add("before")
	batch.add(long)
	if got := readLog(t, path)[logBatchSize:]; got != "before\n"+long+"\n" {
		t.Fatalf("long line wrote %d bytes, or out of order", len(got))
	}
	if cap(batch.errors) > 2*logBatchSize {
		t.Fatalf("batch keeps %d bytes after a long line", cap(batch.errors))
	}
}

// Xray accepts the same path for the access and the error log.
func TestLogBatchKeepsOrderInASharedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xray.log")
	logger := nodeLogger.New(false)
	if err := logger.SetLogFile(path, path); err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	batch := newLogBatch(logger)
	pump := newLogPump(logPumpSize, func(line pumpedLine) { batch.add(line.text) }, batch.flush)

	want := ""
	for _, line := range []string{"first", benchAccessLine, "last"} {
		pump.push(pumpedLine{text: line})
		want += line + "\n"
	}
	if !pump.closeAndWait(time.Second) {
		t.Fatal("pump did not drain")
	}
	if got := readLog(t, path); got != want {
		t.Fatalf("log = %q, want %q", got, want)
	}
}
