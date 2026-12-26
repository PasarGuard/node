package xray

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/pasarguard/node/common"
	nodeLogger "github.com/pasarguard/node/logger"
	"github.com/pasarguard/node/pkg/logstream"
)

const (
	benchAccessLine = "2026/11/04 07:27:52.690940 from 203.0.113.7:60253 accepted tcp:www.example.com:443 [VLESS_REALITY_1 -> DIRECT] email: 1234.some_user"
	benchErrorLine  = "2026/11/04 07:27:52.690940 [Info] [673738803] app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/freedom: connection ends > context canceled"
)

// BenchmarkPumpedLine measures what the log pump does for each Xray output line.
func BenchmarkPumpedLine(b *testing.B) {
	for _, files := range []bool{true, false} {
		for name, text := range map[string]string{"access": benchAccessLine, "error": benchErrorLine} {
			b.Run(fmt.Sprintf("files=%t/%s", files, name), func(b *testing.B) {
				logger := nodeLogger.New(false)
				if files {
					dir := b.TempDir()
					if err := logger.SetLogFile(filepath.Join(dir, "access.log"), filepath.Join(dir, "error.log")); err != nil {
						b.Fatal(err)
					}
				}
				defer logger.Close()
				core := &Core{logs: logstream.NewBuffer(10000), runtimeLogs: newStartupLogRing(10)}
				batch := newLogBatch(logger)
				b.ReportAllocs()
				for b.Loop() {
					core.writePumpedLine(batch, 0, pumpedLine{text: text})
				}
			})
		}
	}
}

func BenchmarkUserSync(b *testing.B) {
	for _, n := range []int{1000, 10000, 50000} {
		for _, dense := range []bool{false, true} {
			b.Run(fmt.Sprintf("%d/dense=%t", n, dense), func(b *testing.B) {
				cfg := &Config{}
				tags := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
				for _, tag := range tags {
					cfg.InboundConfigs = append(cfg.InboundConfigs, &Inbound{Tag: tag, Protocol: Trojan})
				}
				users := make([]*common.User, n)
				for i := range users {
					assigned := tags
					if !dense {
						assigned = tags[i%len(tags) : i%len(tags)+1]
					}
					users[i] = recordingUser(fmt.Sprint(i), assigned...)
				}
				cfg.syncUsers(users)
				b.Run("Full", func(b *testing.B) {
					for b.Loop() {
						_, err := cfg.cloneForSync(users)
						if err != nil {
							b.Fatal(err)
						}
					}
				})
				b.Run("Delta", func(b *testing.B) {
					for b.Loop() {
						cfg.buildInboundUpdates(users)
					}
				})
			})
		}
	}
}
