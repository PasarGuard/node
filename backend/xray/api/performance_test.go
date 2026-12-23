package api

import (
	"fmt"
	"testing"

	"github.com/xtls/xray-core/app/stats/command"
)

func BenchmarkStatResponse(b *testing.B) {
	for _, n := range []int{1000, 10000, 50000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			input := make([]*command.Stat, n)
			for i := range input {
				input[i] = &command.Stat{Name: fmt.Sprintf("user>>>%d>>>traffic>>>uplink", i), Value: 42}
			}
			for b.Loop() {
				buildStatResponse(input)
			}
		})
	}
}
