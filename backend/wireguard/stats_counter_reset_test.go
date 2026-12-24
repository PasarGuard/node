package wireguard

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/pkg/stats"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// counterKernel models the kernel peer table with its traffic counters: a peer created by a
// config starts at zero, ReplacePeers re-creates every peer and Remove drops one.
type counterKernel struct {
	mu    sync.Mutex
	reads int
	peers map[wgtypes.Key]*wgtypes.Peer
}

func newCounterKernel() *counterKernel {
	return &counterKernel{peers: make(map[wgtypes.Key]*wgtypes.Peer)}
}

func (k *counterKernel) ConfigureDevice(_ string, cfg wgtypes.Config) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	if cfg.ReplacePeers {
		k.peers = make(map[wgtypes.Key]*wgtypes.Peer)
	}
	for _, peer := range cfg.Peers {
		if peer.Remove {
			delete(k.peers, peer.PublicKey)
			continue
		}
		if _, exists := k.peers[peer.PublicKey]; !exists {
			k.peers[peer.PublicKey] = &wgtypes.Peer{PublicKey: peer.PublicKey}
		}
	}
	return nil
}

func (k *counterKernel) Device(string) (*wgtypes.Device, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.reads++
	device := &wgtypes.Device{}
	for _, peer := range k.peers {
		device.Peers = append(device.Peers, *peer)
	}
	return device, nil
}

func (k *counterKernel) Close() error { return nil }

// move counts n bytes in each direction on a live peer, as a connected client would.
func (k *counterKernel) move(t *testing.T, publicKey string, n int64) {
	t.Helper()
	key, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	peer, exists := k.peers[key]
	if !exists {
		t.Fatalf("peer %s is not in the kernel", publicKey)
	}
	peer.ReceiveBytes += n
	peer.TransmitBytes += n
	peer.LastHandshakeTime = time.Now()
}

// ageHandshake moves a peer's last handshake into the past, as between WireGuard rekeys.
func (k *counterKernel) ageHandshake(t *testing.T, publicKey string, age time.Duration) {
	t.Helper()
	key, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	peer, exists := k.peers[key]
	if !exists {
		t.Fatalf("peer %s is not in the kernel", publicKey)
	}
	peer.LastHandshakeTime = time.Now().Add(-age)
}

func newCounterTestWG(t *testing.T, client wgClient) *WireGuard {
	t.Helper()
	privateKey, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed to generate key pair: %v", err)
	}
	cfg, err := NewConfig(fmt.Sprintf(`{
		"interface_name":"wg-test",
		"listen_port":51820,
		"address":["10.74.0.1/24"],
		"private_key":"%s"
	}`, privateKey))
	if err != nil {
		t.Fatalf("failed to create config: %v", err)
	}

	return &WireGuard{
		config:       cfg,
		peerStore:    NewPeerStore(),
		statsTracker: stats.New(),
		manager:      &Manager{iFaceName: "wg-test", client: client},
		state:        lifecycleRunning,
	}
}

func counterTestUser(email, publicKey, peerIP string) *common.User {
	user := &common.User{
		Email:   email,
		Proxies: &common.Proxy{Wireguard: &common.Wireguard{PublicKey: publicKey}},
	}
	if peerIP != "" {
		user.Inbounds = []string{"wg-test"}
		user.Proxies.Wireguard.PeerIps = []string{peerIP}
	}
	return user
}

// Every way the node re-creates a kernel peer (full sync ReplacePeers, Restart, remove then
// re-add before or after a stats pull) restarts its counters at zero. The traffic counted on
// both sides of each reset must reach the panel exactly once, including a new counter that
// already passed the old one when it is first sampled, and traffic moved since the last stats
// tick right before a ReplacePeers.
func TestPeerCounterResetsReportEachByteOnce(t *testing.T) {
	ctx := context.Background()
	kernel := newCounterKernel()
	wg := newCounterTestWG(t, kernel)

	keys := make([]string, 3)
	for i := range keys {
		_, publicKey, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("failed to generate key pair: %v", err)
		}
		keys[i] = publicKey
	}
	keep := counterTestUser("1", keys[0], "10.74.0.2/32")
	other := counterTestUser("2", keys[1], "10.74.0.3/32")
	otherWithoutAccess := counterTestUser("2", keys[1], "")
	third := counterTestUser("3", keys[2], "10.74.0.4/32")

	var moved, reportedRx, reportedTx int64
	move := func(publicKey string, n int64) {
		kernel.move(t, publicKey, n)
		moved += n
	}
	sample := func() { wg.updateConnectedPeers(ctx) }
	pull := func() {
		resp, err := wg.GetStats(ctx, &common.StatRequest{Type: common.StatType_UsersStat, Reset_: true})
		if err != nil {
			t.Fatalf("GetStats failed: %v", err)
		}
		for _, stat := range resp.GetStats() {
			switch stat.GetType() {
			case "uplink":
				reportedRx += stat.GetValue()
			case "downlink":
				reportedTx += stat.GetValue()
			}
		}
	}
	mustSync := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("sync failed: %v", err)
		}
	}

	mustSync(wg.SyncUsers(ctx, []*common.User{keep, other}))
	move(keys[0], 1000)
	sample()
	pull()

	// Full sync with a change: ReplacePeers re-creates every peer. The new counter passes
	// the old one (1500) before the next sample.
	move(keys[0], 500)
	sample()
	// Traffic since the last tick, on a recently active peer and on one whose last handshake is
	// past the 45 s online cutoff (WireGuard rekeys only every ~2 minutes). The sync samples both
	// right before ReplacePeers destroys their counters.
	move(keys[0], 25)
	move(keys[1], 60)
	kernel.ageHandshake(t, keys[1], time.Minute)
	mustSync(wg.SyncUsers(ctx, []*common.User{keep, other, third}))
	move(keys[0], 5000)
	sample()
	pull()

	// Restart also re-applies the whole peer set with ReplacePeers.
	move(keys[0], 100)
	sample()
	move(keys[0], 15) // since the last tick
	mustSync(wg.Restart())
	move(keys[0], 50)
	sample()

	// Removed and re-added before the panel pulled the pending delta.
	move(keys[1], 300)
	sample()
	mustSync(wg.UpdateUsers(ctx, []*common.User{otherWithoutAccess}))
	mustSync(wg.UpdateUsers(ctx, []*common.User{other}))
	move(keys[1], 40)
	sample()
	pull()

	// Removed, everything reported, then re-added.
	mustSync(wg.UpdateUsers(ctx, []*common.User{otherWithoutAccess}))
	pull()
	mustSync(wg.UpdateUsers(ctx, []*common.User{other}))
	move(keys[1], 7)
	sample()
	pull()

	if reportedRx != moved || reportedTx != moved {
		t.Fatalf("reported rx %d / tx %d bytes, peers moved %d", reportedRx, reportedTx, moved)
	}
}

// A sample read from the device before a ReplacePeers and applied after the reset mark would
// count the old counter a second time, so sampling must wait for a running peer sync.
func TestUpdateConnectedPeersWaitsForRunningSync(t *testing.T) {
	wg := newCounterTestWG(t, newCounterKernel())

	deviceRead := make(chan struct{}, 1)
	wg.manager.client = &fakeWGClient{
		deviceFn: func(string) (*wgtypes.Device, error) {
			deviceRead <- struct{}{}
			return &wgtypes.Device{}, nil
		},
	}

	wg.syncMu.Lock()
	done := make(chan struct{})
	go func() {
		wg.updateConnectedPeers(context.Background())
		close(done)
	}()

	select {
	case <-deviceRead:
		wg.syncMu.Unlock()
		t.Fatal("stats sampling read the device while a peer sync held syncMu")
	case <-time.After(100 * time.Millisecond):
	}

	wg.syncMu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stats sampling did not finish after the sync released syncMu")
	}
}

func TestPartialRemovalSamplesPendingTraffic(t *testing.T) {
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	key := mustGeneratePublicKey(t)
	if err := wg.SyncUser(t.Context(), counterTestUser("alice", key, "10.74.0.2/32")); err != nil {
		t.Fatal(err)
	}
	k.move(t, key, 42)
	k.ageHandshake(t, key, time.Hour)
	if err := wg.SyncUser(t.Context(), counterTestUser("alice", key, "")); err != nil {
		t.Fatal(err)
	}
	if got := wg.statsTracker.GetUsersStats(t.Context(), true); statValueByType(t, got, "uplink") != 42 {
		t.Fatalf("lost peer traffic: %v", got)
	}
}

func TestPeerTransferSeparatesPendingTraffic(t *testing.T) {
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	key := mustGeneratePublicKey(t)
	old := counterTestUser("alice", key, "10.74.0.2/32")
	if err := wg.SyncUser(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	k.move(t, key, 42)
	wg.updateConnectedPeers(t.Context())
	if err := wg.UpdateUsers(t.Context(), []*common.User{counterTestUser("alice", key, ""), counterTestUser("bob", key, "10.74.0.2/32")}); err != nil {
		t.Fatal(err)
	}
	k.move(t, key, 5)
	wg.updateConnectedPeers(t.Context())
	got := map[string]int64{}
	for _, s := range wg.statsTracker.GetUsersStats(t.Context(), true).Stats {
		if s.Type == "uplink" {
			got[s.Name] += s.Value
		}
	}
	if got["alice"] != 42 || got["bob"] != 5 {
		t.Fatalf("traffic after transfer = %v", got)
	}
	if len(wg.statsTracker.GetUsersStats(t.Context(), true).Stats) != 0 {
		t.Fatal("traffic counted twice")
	}
}

func TestLastUpdateRevokesPeer(t *testing.T) {
	wg := newCounterTestWG(t, newCounterKernel())
	key := mustGeneratePublicKey(t)
	if err := wg.UpdateUsers(t.Context(), []*common.User{counterTestUser("alice", key, "10.74.0.2/32"), counterTestUser("alice", key, "")}); err != nil {
		t.Fatal(err)
	}
	if wg.peerStore.GetByEmail("alice") != nil {
		t.Fatal("earlier grant overrode final revocation")
	}
}

func TestRevocationSurvivesCancellation(t *testing.T) {
	for _, mode := range []string{"targeted", "full"} {
		t.Run(mode, func(t *testing.T) {
			for _, when := range []string{"queued", "sampling"} {
				t.Run(when, func(t *testing.T) {
					k := newCounterKernel()
					wg := newCounterTestWG(t, k)
					key := mustGeneratePublicKey(t)
					if err := wg.SyncUser(t.Context(), counterTestUser("alice", key, "10.74.0.2/32")); err != nil {
						t.Fatal(err)
					}
					k.move(t, key, 7)
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					if when == "queued" {
						cancel()
					} else {
						wg.manager.client = &fakeWGClient{deviceFn: func(name string) (*wgtypes.Device, error) { cancel(); return k.Device(name) }, configureDeviceFn: k.ConfigureDevice}
					}
					var err error
					if mode == "full" {
						err = wg.SyncUsers(ctx, nil)
					} else {
						err = wg.SyncUser(ctx, counterTestUser("alice", key, ""))
					}
					if err != nil {
						t.Fatal(err)
					}
					device, _ := k.Device("")
					if len(device.Peers) != 0 || wg.peerStore.GetByEmail("alice") != nil {
						t.Fatal("revocation not applied")
					}
					if got := wg.statsTracker.GetUsersStats(t.Context(), true).Stats; len(got) != 2 || got[0].Value != 7 {
						t.Fatalf("lost final counters: %v", got)
					}
				})
			}
		})
	}
}

func TestCancelledPartialSyncOnlyRevokes(t *testing.T) {
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	alice := counterTestUser("alice", mustGeneratePublicKey(t), "10.74.0.2/32")
	bob := counterTestUser("bob", mustGeneratePublicKey(t), "10.74.0.3/32")
	if err := wg.UpdateUsers(t.Context(), []*common.User{alice, bob}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := wg.UpdateUsers(ctx, []*common.User{{Email: "alice"}, counterTestUser("bob", mustGeneratePublicKey(t), "10.74.0.3/32"), counterTestUser("carol", mustGeneratePublicKey(t), "10.74.0.4/32")})
	if err != context.Canceled {
		t.Fatalf("expected cancellation for skipped grants, got %v", err)
	}
	device, _ := k.Device("")
	if len(device.Peers) != 1 || device.Peers[0].PublicKey.String() != bob.Proxies.Wireguard.PublicKey || wg.peerStore.GetByEmail("alice") != nil || wg.peerStore.GetByEmail("carol") != nil {
		t.Fatal("canceled batch should only remove alice")
	}
}

func TestCancelledPartialSyncRevokesOutOfRangePeer(t *testing.T) {
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	key := mustGeneratePublicKey(t)
	if err := wg.UpdateUsers(t.Context(), []*common.User{counterTestUser("alice", key, "10.74.0.2/32"), counterTestUser("bob", mustGeneratePublicKey(t), "10.74.0.3/32")}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := wg.UpdateUsers(ctx, []*common.User{counterTestUser("alice", key, "10.75.0.2/32"), {Email: "bob"}}); err != nil {
		t.Fatal(err)
	}
	device, _ := k.Device("")
	if len(device.Peers) != 0 || len(wg.peerStore.GetAll()) != 0 {
		t.Fatal("out-of-range peer still authorized")
	}
}

func TestCanceledSameKeyUpdates(t *testing.T) {
	for _, transfer := range []bool{false, true} {
		k := newCounterKernel()
		wg := newCounterTestWG(t, k)
		key := mustGeneratePublicKey(t)
		old := counterTestUser("alice", key, "10.74.0.2/32")
		if !transfer {
			old.Proxies.Wireguard.PeerIps = append(old.Proxies.Wireguard.PeerIps, "10.74.0.3/32")
		}
		if err := wg.SyncUser(t.Context(), old); err != nil {
			t.Fatal(err)
		}
		k.move(t, key, 7)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		next := counterTestUser("alice", key, "10.74.0.2/32")
		users := []*common.User{next}
		if transfer {
			next.Email = "bob"
			users = append(users, &common.User{Email: "alice"})
		}
		var replaced bool
		wg.manager.client = &fakeWGClient{deviceFn: k.Device, configureDeviceFn: func(name string, cfg wgtypes.Config) error {
			for _, p := range cfg.Peers {
				replaced = p.ReplaceAllowedIPs && len(p.AllowedIPs) == 1
			}
			return k.ConfigureDevice(name, cfg)
		}}
		if err := wg.UpdateUsers(ctx, users); err != nil {
			t.Fatal(err)
		}
		peer := wg.peerStore.GetByEmail(next.Email)
		device, _ := k.Device("")
		if peer == nil || len(peer.AllowedIPs) != 1 || len(device.Peers) != 1 || device.Peers[0].ReceiveBytes != 7 || replaced == transfer {
			t.Fatalf("incorrect same-key update, transfer=%v", transfer)
		}
	}
}

func TestCanceledCoupledTransfersKeepBothOwners(t *testing.T) {
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	a, b := mustGeneratePublicKey(t), mustGeneratePublicKey(t)
	alice := counterTestUser("alice", a, "10.74.0.2/32")
	bob := counterTestUser("bob", b, "10.74.0.3/32")
	if err := wg.UpdateUsers(t.Context(), []*common.User{alice, bob}); err != nil {
		t.Fatal(err)
	}
	k.move(t, a, 11)
	k.move(t, b, 22)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	nextAlice := counterTestUser("alice", b, "10.74.0.3/32")
	nextAlice.Proxies.Wireguard.PeerIps = append(nextAlice.Proxies.Wireguard.PeerIps, "10.74.0.4/32")
	nextBob := counterTestUser("bob", a, "10.74.0.2/32")
	if err := wg.UpdateUsers(ctx, []*common.User{nextAlice, nextBob}); err != context.Canceled {
		t.Fatalf("expected deferred transfers, got %v", err)
	}
	for key, email := range map[string]string{a: "alice", b: "bob"} {
		if peer := wg.peerStore.GetByEmail(email); peer == nil || peer.PublicKey.String() != key {
			t.Fatalf("lost mapping for %s", email)
		}
		if got := wg.statsTracker.GetStatsEntries([]string{key})[key]; got == nil || got.Email != email {
			t.Fatalf("wrong accounting owner for %s", email)
		}
	}
	if err := wg.UpdateUsers(t.Context(), []*common.User{{Email: "alice"}, {Email: "bob"}}); err != nil {
		t.Fatal(err)
	}
	device, _ := k.Device("")
	if len(device.Peers) != 0 {
		t.Fatal("targeted removal left orphaned peers")
	}
}

func TestCanceledTransferStillRevokesPreviousOwner(t *testing.T) {
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	key := mustGeneratePublicKey(t)
	if err := wg.SyncUser(t.Context(), counterTestUser("alice", key, "10.74.0.2/32")); err != nil {
		t.Fatal(err)
	}
	k.move(t, key, 7)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := wg.UpdateUsers(ctx, []*common.User{{Email: "alice"}, counterTestUser("bob", key, "10.74.0.3/32")})
	if err != context.Canceled {
		t.Fatalf("expected skipped grant, got %v", err)
	}
	device, _ := k.Device("")
	if len(device.Peers) != 0 || len(wg.peerStore.GetAll()) != 0 {
		t.Fatal("skipped transfer suppressed Alice's revocation")
	}
	entry := wg.statsTracker.GetStatsEntries([]string{key})[key]
	if entry == nil || !entry.IsDeleted || entry.Email != "alice" || entry.CurrentRx-entry.BaseRx != 7 {
		t.Fatalf("incorrect final accounting: %+v", entry)
	}
}

func TestCanceledPartialSyncPreservesPrefixOwners(t *testing.T) {
	wg := newCounterTestWG(t, newCounterKernel())
	a, b, c := mustGeneratePublicKey(t), mustGeneratePublicKey(t), mustGeneratePublicKey(t)
	if err := wg.UpdateUsers(t.Context(), []*common.User{
		counterTestUser("alice", a, "10.74.0.2/32"),
		counterTestUser("bob", b, "10.74.0.0/25"),
		counterTestUser("carol", c, "10.74.0.128/25"),
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := wg.UpdateUsers(ctx, []*common.User{
		counterTestUser("alice", a, "10.74.0.3/32"),
		counterTestUser("bob", b, "10.74.0.2/32"),
		counterTestUser("carol", c, "10.74.0.130/32"),
	})
	if err != context.Canceled {
		t.Fatalf("expected deferred grant, got %v", err)
	}
	for email, want := range map[string]string{"alice": "10.74.0.2/32", "bob": "10.74.0.0/25", "carol": "10.74.0.130/32"} {
		if peer := wg.peerStore.GetByEmail(email); peer == nil || len(peer.AllowedIPs) != 1 || peer.AllowedIPs[0].String() != want {
			t.Errorf("%s: expected %s, got %+v", email, want, peer)
		}
	}
}

func TestStreamBatchSharesRemovalAndRotationSample(t *testing.T) {
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	var updates []*common.User
	for i := 0; i < 32; i++ {
		email := fmt.Sprintf("user%d", i)
		key := mustGeneratePublicKey(t)
		ip := fmt.Sprintf("10.74.0.%d/32", i+2)
		if err := wg.SyncUser(t.Context(), counterTestUser(email, key, ip)); err != nil {
			t.Fatal(err)
		}
		k.move(t, key, 42)
		if i%2 == 0 {
			updates = append(updates, counterTestUser(email, key, ""))
		} else {
			updates = append(updates, counterTestUser(email, mustGeneratePublicKey(t), ip))
		}
	}
	writes := 0
	wg.manager.client = &fakeWGClient{deviceFn: k.Device, configureDeviceFn: func(name string, cfg wgtypes.Config) error {
		writes++
		if len(cfg.Peers) > 32 || k.reads != writes {
			t.Fatalf("configs=%d reads=%d writes=%d", len(cfg.Peers), k.reads, writes)
		}
		return k.ConfigureDevice(name, cfg)
	}}
	if err := wg.SyncUserBatch(t.Context(), updates); err != nil {
		t.Fatal(err)
	}
	// 16 removals + 16 two-config rotations exceed wgctrl's 32-config
	// single-message limit. Each kernel update needs a fresh snapshot.
	if k.reads != 2 || writes != 2 {
		t.Fatalf("got %d device reads and %d writes, want 2 each", k.reads, writes)
	}
	got := map[string]int64{}
	for _, s := range wg.statsTracker.GetUsersStats(t.Context(), true).Stats {
		if s.Type == "uplink" {
			got[s.Name] += s.Value
		}
	}
	for i, user := range updates {
		if got[user.Email] != 42 {
			t.Errorf("%s traffic = %d", user.Email, got[user.Email])
		}
		peer := wg.peerStore.GetByEmail(user.Email)
		if (i%2 == 0 && peer != nil) || (i%2 == 1 && (peer == nil || peer.PublicKey.String() != user.Proxies.Wireguard.PublicKey)) {
			t.Errorf("wrong peer for %s", user.Email)
		}
	}
}
