package xray

import (
	"bufio"
	"context"
	"io"
	"strings"
	"sync"
	"time"

	nodeLogger "github.com/pasarguard/node/logger"
	"github.com/pasarguard/node/pkg/logstream"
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
	if logger == nil || !logger.Enabled() {
		return
	}
	logger.Log(logLevel(line), line)
}

// logLevel picks the log file of an Xray output line: LogInfo for the access log, LogError
// for the error log.
func logLevel(line string) nodeLogger.LogLevel {
	if isAccessLog(line) {
		return nodeLogger.LogInfo
	}
	return nodeLogger.LogError
}

// logBatchSize is how many bytes a logBatch collects per log file before it writes them.
const logBatchSize = 64 * 1024

// logBatch collects the lines of the log pump, so that many lines cost one file write. Only
// the pump goroutine uses it. With stdout output on (debug mode), or with one file for both logs,
// it writes line by line, which keeps access and error lines in order there.
type logBatch struct {
	logger  *nodeLogger.Logger
	enabled bool
	direct  bool
	access  []byte
	errors  []byte
}

func newLogBatch(logger *nodeLogger.Logger) *logBatch {
	return &logBatch{
		logger:  logger,
		enabled: logger.Enabled(),
		direct:  logger.OutputsLogs() || logger.SharesFile(),
	}
}

func (b *logBatch) add(line string) {
	if !b.enabled {
		return
	}
	level := logLevel(line)
	if b.direct {
		b.logger.Log(level, line)
		return
	}

	buf := &b.access
	if level == nodeLogger.LogError {
		buf = &b.errors
	}
	if len(*buf) > 0 && len(*buf)+len(line)+1 > logBatchSize {
		b.write(level, buf)
	}
	*buf = append(append(*buf, line...), '\n')
	if len(*buf) >= logBatchSize {
		b.write(level, buf)
	}
}

// flush writes the collected lines to their files.
func (b *logBatch) flush() {
	b.write(nodeLogger.LogInfo, &b.access)
	b.write(nodeLogger.LogError, &b.errors)
}

func (b *logBatch) write(level nodeLogger.LogLevel, buf *[]byte) {
	if len(*buf) == 0 {
		return
	}
	b.logger.WriteBlock(level, *buf)
	if cap(*buf) > 2*logBatchSize {
		*buf = nil // do not keep the memory of one very long line
		return
	}
	*buf = (*buf)[:0]
}

// writePumpedLine records a line from the log pump. batch and generation belong to the process
// that printed the line: the pump can outlive Stop, and after the next Start its lines must not
// reach the new process's diagnostics, runtime tail or log stream.
func (c *Core) writePumpedLine(batch *logBatch, generation uint64, line pumpedLine) {
	var current bool
	if line.startup {
		current = c.recordStartupLogFrom(generation, line.text)
	} else {
		current = c.recordRuntimeLogFrom(generation, line.text)
	}
	if current {
		c.publishLog(line.text)
	}
	if batch != nil {
		batch.add(line.text)
	}
}

// publishLog sends a line to the log stream. Xray writes its version banner and crash reports
// without a time, and the lines about dropped output come from the node: they get the time now,
// in the local zone like Xray's own lines.
func (c *Core) publishLog(line string) {
	if c.logs != nil {
		c.logs.Publish(logstream.EnsureStamp(time.Now(), line))
	}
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
	c.publishLog(output)
	c.detectLogType(output)
}

func (c *Core) captureRuntimeLogLine(output string) {
	c.RecordRuntimeLog(output)
	c.publishLog(output)
	c.detectLogType(output)
}
