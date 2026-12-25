//go:build unix

package xray

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	nodeLogger "github.com/pasarguard/node/logger"
)

// A named pipe nobody reads stands in for a stalled disk: once it is full, a write blocks.
func TestStalledBatchWriteBlocksNeitherPushNorClose(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "error.log")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Skipf("named pipes are not available: %v", err)
	}
	logger := nodeLogger.New(false)
	if err := logger.SetLogFile("", fifo); err != nil {
		t.Fatal(err)
	}
	batch := newLogBatch(logger)
	pump := newLogPump(4, func(line pumpedLine) { batch.add(line.text) }, batch.flush)

	pushed := make(chan struct{})
	go func() {
		defer close(pushed)
		line := strings.Repeat("a", 1023)
		// Feed until the writer is stuck and the queue behind it overflows.
		for deadline := time.Now().Add(5 * time.Second); pump.dropped.Load() < 100 && time.Now().Before(deadline); {
			pump.push(pumpedLine{text: line})
			time.Sleep(50 * time.Microsecond)
		}
	}()
	select {
	case <-pushed:
	case <-time.After(10 * time.Second):
		t.Fatal("push blocked behind a stalled write")
	}
	if pump.closeAndWait(50 * time.Millisecond) {
		t.Fatal("the pump drained although the write was stalled")
	}

	closed := make(chan struct{})
	go func() {
		logger.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited for the stalled write")
	}
	select {
	case <-pump.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the pump did not end after its file was closed")
	}
}
