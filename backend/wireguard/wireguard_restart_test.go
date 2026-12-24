package wireguard

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/pasarguard/node/common"
	nodeconfig "github.com/pasarguard/node/config"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestWireGuardRestartWithUnreadDisabledPeer(t *testing.T) {
	wg, kernel, alice, _ := batchFixture(t)
	key := wg.peerStore.GetByEmail("alice").PublicKey
	bob := wg.peerStore.GetByEmail("bob").PublicKey
	kernel.move(t, alice, 42)
	wg.updateConnectedPeers(t.Context())

	writeErr := errors.New("replacement failed")
	wg.manager.client = &fakeWGClient{
		deviceFn: func(string) (*wgtypes.Device, error) { return nil, errors.New("read unavailable") },
		configureDeviceFn: func(name string, cfg wgtypes.Config) error {
			if !cfg.ReplacePeers {
				return kernel.ConfigureDevice(name, cfg)
			}
			if len(cfg.Peers) != 1 || cfg.Peers[0].PublicKey != bob {
				t.Fatalf("expected replacement with only Bob, got %+v", cfg)
			}
			if writeErr != nil {
				return writeErr
			}
			return kernel.ConfigureDevice(name, cfg)
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := wg.UpdateUsers(ctx, []*common.User{{Email: "alice"}, counterTestUser("carol", alice, "10.74.0.4/32")})
	if err != context.Canceled || wg.pendingCounters[key] != "alice" {
		t.Fatalf("expected a disabled peer pending cleanup, got pending=%v err=%v", wg.pendingCounters, err)
	}

	if err := wg.Restart(); !errors.Is(err, writeErr) || wg.pendingCounters[key] != "alice" {
		t.Fatalf("expected replacement failure with pending cleanup preserved, got pending=%v err=%v", wg.pendingCounters, err)
	}
	writeErr = nil
	if err := wg.Restart(); err != nil {
		t.Fatalf("restart with unread counters: %v", err)
	}
	if len(wg.pendingCounters) != 0 || len(kernel.peers) != 1 || kernel.peers[bob] == nil {
		t.Fatalf("expected only Bob after replacement, got pending=%v peers=%v", wg.pendingCounters, kernel.peers)
	}
	report := wg.statsTracker.GetUsersStats(t.Context(), true).Stats
	if len(report) != 2 || report[0].Name != "alice" || report[0].Value != 42 ||
		report[1].Name != "alice" || report[1].Value != 42 {
		t.Fatalf("expected previously sampled traffic in both directions, got %v", report)
	}
}

func TestWireGuardRestartConcurrentWithShutdown(t *testing.T) {
	privateKey, publicKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed to generate key pair: %v", err)
	}

	wgCfg := mustNewWireGuardConfigForLifecycle(t, fmt.Sprintf(`{
		"interface_name":"wg-test-restart",
		"listen_port":51820,
		"address":["10.91.0.1/24"],
		"private_key":"%s"
	}`, privateKey))

	users := []*common.User{
		{
			Email:    "user@example.com",
			Inbounds: []string{"wg-test-restart"},
			Proxies: &common.Proxy{
				Wireguard: &common.Wireguard{
					PublicKey: publicKey, PeerIps: []string{"10.91.0.2/32"},
				},
			},
		},
	}

	managerFactory := func(string) (*Manager, error) {
		return &Manager{
			iFaceName: "wg-test-restart",
			client:    &fakeWGClient{},
			nl: mockNetlinkOps{
				parseAddrFn: func(_ string) (*netlink.Addr, error) { return nil, nil },
				linkAddFn:   func(_ netlink.Link) error { return nil },
				linkByName: func(name string) (netlink.Link, error) {
					return nil, nil
				},
				addrAddFn:   func(_ netlink.Link, _ *netlink.Addr) error { return nil },
				linkSetUpFn: func(_ netlink.Link) error { return nil },
				linkDelFn:   func(_ netlink.Link) error { return nil },
			},
			configure: func(_ wgClient, _ string, cfg wgtypes.Config) error {
				return nil
			},
		}, nil
	}

	cfg := &nodeconfig.Config{
		LogBufferSize:               1,
		StatsUpdateIntervalSeconds:  10,
		StatsCleanupIntervalSeconds: 10,
	}

	wg, err := newWithManagerFactory(cfg, wgCfg, users, managerFactory)
	if err != nil {
		t.Fatalf("expected startup success, got error: %v", err)
	}
	defer wg.Shutdown()

	var wgWait sync.WaitGroup
	wgWait.Add(2)

	go func() {
		defer wgWait.Done()
		for range 10 {
			_ = wg.Restart()
		}
	}()

	go func() {
		defer wgWait.Done()
		wg.Shutdown()
	}()

	wgWait.Wait()
}
