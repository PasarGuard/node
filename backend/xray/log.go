package xray

import (
	"bufio"
	"context"
	"io"
	"strings"
	"sync"

	nodeLogger "github.com/pasarguard/node/logger"
)

var bufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 64*1024)
		return &buf
	},
}

func isAccessLog(log string) bool {
	if !strings.Contains(log, "from ") || !strings.Contains(log, " email:") {
		return false
	}
	return strings.Contains(log, " accepted tcp:") || strings.Contains(log, " accepted udp:")
}

// isAccessLogEntry reports whether line is an Xray access-log entry, accepted or rejected:
// "[date time] from <source> accepted|rejected ...". It compares fields because Xray writes
// two spaces after "rejected" when the entry has no destination.
func isAccessLogEntry(line string) bool {
	fields := strings.Fields(line)
	for i := 0; i < len(fields) && i < 3; i++ {
		if fields[i] == "from" {
			return i+2 < len(fields) && (fields[i+2] == "accepted" || fields[i+2] == "rejected")
		}
	}
	return false
}

func (c *Core) detectLogType(log string) {
	writeLogFile(c.logger, log)
}

// writeLogFile writes an Xray output line to the access or the error log file.
func writeLogFile(logger *nodeLogger.Logger, line string) {
	if logger == nil {
		return
	}

	if isAccessLog(line) {
		logger.Log(nodeLogger.LogInfo, line)
		return
	}

	logger.Log(nodeLogger.LogError, line)
}

// writePumpedLine records a line from the log pump. logger and generation belong to the process
// that printed the line: the pump can outlive Stop, and after the next Start its lines must not
// reach the new process's diagnostics, runtime tail or log stream.
func (c *Core) writePumpedLine(logger *nodeLogger.Logger, generation uint64, line pumpedLine) {
	var current bool
	if line.startup {
		current = c.recordStartupLogFrom(generation, line.text)
	} else {
		current = c.recordRuntimeLogFrom(generation, line.text)
	}
	if current && c.logs != nil {
		c.logs.Publish(line.text)
	}
	writeLogFile(logger, line.text)
}

func (c *Core) captureProcessLogs(ctx context.Context, pipe io.Reader, pump *logPump) {
	scanner := bufio.NewScanner(pipe)
	bufp := bufPool.Get().(*[]byte)
	scanner.Buffer(*bufp, 1024*1024)
	defer bufPool.Put(bufp)

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return // Exit gracefully if stop signal received
		default:
			pump.push(pumpedLine{text: scanner.Text(), startup: c.isStartupLogPhase()})
		}
	}
}

func (c *Core) recordProcessLog(output string) {
	if c.isStartupLogPhase() {
		c.captureStartupLogLine(output)
		return
	}
	c.captureRuntimeLogLine(output)
}

func (c *Core) captureStartupLogLine(output string) {
	c.RecordStartupLog(output)
	if c.logs != nil {
		c.logs.Publish(output)
	}
	c.detectLogType(output)
}

func (c *Core) captureRuntimeLogLine(output string) {
	c.RecordRuntimeLog(output)
	if c.logs != nil {
		c.logs.Publish(output)
	}
	c.detectLogType(output)
}
