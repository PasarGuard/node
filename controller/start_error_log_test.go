package controller

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"testing"

	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/config"
)

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(previous) })
	return &out
}

func TestStartBackendLogsWhyItFailed(t *testing.T) {
	out := captureLog(t)
	c := New(&config.Config{})

	err := c.StartBackend(context.Background(), &common.Backend{Type: common.BackendType_XRAY, Config: "{"})
	if err == nil {
		t.Fatal("expected a broken config to be refused")
	}
	if !strings.Contains(out.String(), "failed to start the backend: "+err.Error()) {
		t.Fatalf("the reason %q is not in the log: %q", err, out.String())
	}
}

func TestLogStartErrorKeepsOnlyTheFirstLine(t *testing.T) {
	out := captureLog(t)
	logStartError(errors.New("no answer from the API. Recent xray logs:\nfrom 203.0.113.5 accepted tcp:example.org:443"))
	if got := strings.Count(out.String(), "\n"); got != 1 || strings.Contains(out.String(), "203.0.113.5") {
		t.Fatalf("unexpected log: %q", out.String())
	}
}
