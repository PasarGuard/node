package logger

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
)

type LogLevel string

const (
	LogDebug    LogLevel = "Debug"
	LogInfo     LogLevel = "Info"
	LogWarning  LogLevel = "Warning"
	LogError    LogLevel = "Error"
	LogCritical LogLevel = "Critical"
)

// DisabledLog is the value Xray accepts for "access" or "error" to turn that log off.
// It is not a file name.
const DisabledLog = "none"

type Logger struct {
	outputLogs    bool
	accessLogFile *os.File
	errorLogFile  *os.File
	accessLogger  *log.Logger
	errorLogger   *log.Logger
	mu            sync.RWMutex
}

func New(outputLogs bool) *Logger {
	return &Logger{
		outputLogs: outputLogs,
	}
}

// openLogFile opens path for appending, creating the file and its directory if needed.
// An empty path or DisabledLog means no file: it returns nil, nil.
func openLogFile(path string) (*os.File, error) {
	if path == "" || path == DisabledLog {
		return nil, nil
	}

	// Ensure the directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}

	// Try to open the file, create if not exists, and append to it
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0666)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (l *Logger) SetLogFile(accessPath, errorPath string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	var err error

	if l.accessLogFile, err = openLogFile(accessPath); err != nil {
		return fmt.Errorf("failed to open access log: %w", err)
	}
	if l.accessLogFile != nil {
		l.accessLogger = log.New(l.accessLogFile, "", 0)
	}

	if l.errorLogFile, err = openLogFile(errorPath); err != nil {
		return fmt.Errorf("failed to open error log: %w", err)
	}
	if l.errorLogFile != nil {
		l.errorLogger = log.New(l.errorLogFile, "", 0)
	}

	return nil
}

// Log writes message to the access or error log file. The lock only covers reading the
// writers: a write stuck on a stalled file must not keep Close waiting. A write that races
// with Close fails on the closed file and the line is dropped.
func (l *Logger) Log(level LogLevel, message string) {
	l.mu.RLock()
	target := l.accessLogger
	if level == LogError || level == LogCritical {
		target = l.errorLogger
	}
	outputLogs := l.outputLogs
	l.mu.RUnlock()

	if target != nil {
		target.Println(message)
	}
	if outputLogs {
		fmt.Println(message)
	}
}

// Enabled reports whether Log writes anywhere: to a log file or to stdout.
func (l *Logger) Enabled() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.outputLogs || l.accessLogger != nil || l.errorLogger != nil
}

// OutputsLogs reports whether Log also prints every message to stdout.
func (l *Logger) OutputsLogs() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.outputLogs
}

// SharesFile reports whether the access and the error log are the same file.
func (l *Logger) SharesFile() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.accessLogFile == nil || l.errorLogFile == nil {
		return false
	}
	access, accessErr := l.accessLogFile.Stat()
	errors, errorsErr := l.errorLogFile.Stat()
	return accessErr == nil && errorsErr == nil && os.SameFile(access, errors)
}

// WriteBlock appends whole lines, each ending in a newline, to the log file that Log would
// use for level, in one write. It never prints to stdout. As in Log, the lock does not cover
// the write, and a block that races with Close is dropped.
func (l *Logger) WriteBlock(level LogLevel, block []byte) {
	l.mu.RLock()
	file := l.accessLogFile
	if level == LogError || level == LogCritical {
		file = l.errorLogFile
	}
	l.mu.RUnlock()

	if file != nil {
		_, _ = file.Write(block)
	}
}

func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.accessLogFile != nil {
		l.accessLogFile.Close()
		l.accessLogFile = nil
	}
	if l.errorLogFile != nil {
		l.errorLogFile.Close()
		l.errorLogFile = nil
	}
}
