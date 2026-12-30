package mtproto

import (
	"testing"
	"time"
)

func TestStreamLine(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)
	for line, want := range map[string]string{
		"2026-12-30T12:44:14.035499Z  WARN telemt::api: slow": "2026/12/30 12:44:14.035499 [Warning] telemt::api: slow",
		"2026-12-30T12:44:14.035499Z DEBUG telemt::api: a  b": "2026/12/30 12:44:14.035499 [Debug] telemt::api: a  b",
		"MAESTRO: Telemt MTProxy v3.5.14":                     "2026/01/02 03:04:05.000006 [Info] MAESTRO: Telemt MTProxy v3.5.14",
		"[telemt] Error: Config error: TOML parse error":      "2026/01/02 03:04:05.000006 [Error] Config error: TOML parse error",
		"thread 'main' (7) panicked at src/main.rs:1:1:":      "2026/01/02 03:04:05.000006 [Error] thread 'main' (7) panicked at src/main.rs:1:1:",
	} {
		if got := streamLine(now, line); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestHideSecrets(t *testing.T) {
	for line, want := range map[string]string{
		"MAESTRO: DD: tg://proxy?server=192.0.2.2&port=443&secret=dd0011": "MAESTRO: DD: tg://proxy?server=192.0.2.2&port=443&secret=[redacted]",
		"https://t.me/proxy?secret=ee00&server=a":                         "https://t.me/proxy?secret=[redacted]&server=a",
		"proxy-secret download failed":                                    "proxy-secret download failed",
	} {
		if got := hideSecrets(line); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
