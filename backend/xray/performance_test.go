package xray

import (
	"fmt"
	"testing"

	"github.com/pasarguard/node/common"
)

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
