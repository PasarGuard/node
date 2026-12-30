package logstream

import (
	"testing"
	"time"
)

func TestEnsureStamp(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)
	for line, want := range map[string]string{
		"Xray 26.12.22 (Xray, Penetrates Everything.)": "2026/01/02 03:04:05.000006 Xray 26.12.22 (Xray, Penetrates Everything.)",
		"\tmain.main()": "2026/01/02 03:04:05.000006 \tmain.main()",
		"2025/12/30 12:30:59.882778 [Warning] core: started": "2025/12/30 12:30:59.882778 [Warning] core: started",
		"2025/12/30 12:30:59 http: panic serving":            "2025/12/30 12:30:59 http: panic serving",
	} {
		if got := EnsureStamp(at, line); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
