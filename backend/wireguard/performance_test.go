package wireguard

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/pasarguard/node/pkg/stats"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func BenchmarkSamplePeers(b *testing.B) {
	for _, n := range []int{1000, 10000, 50000} {
		for _, dense := range []bool{false, true} {
			b.Run(fmt.Sprintf("%d/dense=%t", n, dense), func(b *testing.B) {
				device := &wgtypes.Device{Peers: make([]wgtypes.Peer, n)}
				store := NewPeerStore()
				for i := range device.Peers {
					p := &device.Peers[i]
					binary.LittleEndian.PutUint64(p.PublicKey[:], uint64(i))
					if dense || i%100 == 0 {
						p.LastHandshakeTime = time.Now()
					}
					store.Init([]*PeerInfo{{PublicKey: p.PublicKey, Email: fmt.Sprint(i)}})
				}
				client := &fakeWGClient{deviceFn: func(string) (*wgtypes.Device, error) { return device, nil }}
				wg := &WireGuard{
					manager:      &Manager{iFaceName: "test", client: client},
					config:       &Config{},
					peerStore:    store,
					statsTracker: stats.New(),
				}
				ctx := b.Context()
				wg.updateConnectedPeers(ctx)
				for b.Loop() {
					wg.updateConnectedPeers(ctx)
				}
			})
		}
	}
}
