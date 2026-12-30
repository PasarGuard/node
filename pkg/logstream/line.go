package logstream

import (
	"regexp"
	"time"
)

// TimeFormat is the timestamp that starts every line of the log stream, as Xray writes it.
// The panel reads the time from it.
const TimeFormat = "2006/01/02 15:04:05.000000"

var timestamp = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?( |$)`)

// Stamp puts a timestamp before line.
func Stamp(at time.Time, line string) string {
	return at.Format(TimeFormat) + " " + line
}

// EnsureStamp puts a timestamp before line unless it starts with one.
func EnsureStamp(at time.Time, line string) string {
	if timestamp.MatchString(line) {
		return line
	}
	return Stamp(at, line)
}
