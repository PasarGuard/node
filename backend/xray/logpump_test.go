package xray

import (
	"strings"
	"sync"
	"testing"
	"time"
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
