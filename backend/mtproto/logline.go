package mtproto

import (
	"regexp"
	"strings"
	"time"

	"github.com/pasarguard/node/pkg/logstream"
)

var (
	// telemtLine is a line of telemt's logger: "2026-12-30T12:44:14.032587Z  WARN telemt::api: text".
	telemtLine = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+(TRACE|DEBUG|INFO|WARN|ERROR)\s+(.*)$`)
	// telemtFailure is how telemt reports a config error or a crash, which bypass its logger.
	telemtFailure = regexp.MustCompile(`^(\[telemt\] Error:|thread '.*' .*panicked at )`)
	// linkSecret is the secret in a proxy link, with which anyone can connect as the user.
	linkSecret = regexp.MustCompile(`([?&]secret=)[^&\s"]+`)
)

var telemtLevels = map[string]string{"TRACE": "Debug", "DEBUG": "Debug", "INFO": "Info", "WARN": "Warning", "ERROR": "Error"}

// hideSecrets removes the user secrets that telemt prints in proxy links.
func hideSecrets(line string) string {
	return linkSecret.ReplaceAllString(line, "${1}[redacted]")
}

// streamLine writes a line of telemt as the other cores write theirs: the time, then the level.
// Lines that telemt prints without its logger, such as its banner, get the time now.
func streamLine(now time.Time, line string) string {
	if match := telemtLine.FindStringSubmatch(line); match != nil {
		if at, err := time.Parse(time.RFC3339Nano, match[1]); err == nil {
			return logstream.Stamp(at, "["+telemtLevels[match[2]]+"] "+match[3])
		}
	}
	level := "Info"
	if telemtFailure.MatchString(line) {
		level = "Error"
	}
	return logstream.Stamp(now.UTC(), "["+level+"] "+strings.TrimPrefix(line, "[telemt] Error: "))
}
