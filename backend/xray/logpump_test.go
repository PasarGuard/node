package xray

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasarguard/node/pkg/logstream"
)

func TestLogPumpKeepsOrder(t *testing.T) {
	var mu sync.Mutex
	var got []string
	pump := newLogPump(16, func(line pumpedLine) {
		mu.Lock()
		got = append(got, line.text)
		mu.Unlock()
	})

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
	})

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
	pump := newLogPump(4, func(line pumpedLine) { got = append(got, line.text) })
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
