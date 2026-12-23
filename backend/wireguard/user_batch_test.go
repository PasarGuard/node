package wireguard

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/common"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func batchFixture(t *testing.T) (*WireGuard, *counterKernel, string, string) {
	t.Helper()
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	a, b := mustGeneratePublicKey(t), mustGeneratePublicKey(t)
	if err := wg.UpdateUsers(t.Context(), []*common.User{counterTestUser("alice", a, "10.74.0.2/32"), counterTestUser("bob", b, "10.74.0.3/32")}); err != nil {
		t.Fatal(err)
	}
	return wg, k, a, b
}

func TestBatchSamplesAtDestruction(t *testing.T) {
	for _, fail := range []bool{false, true} {
		wg, k, _, bob := batchFixture(t)
		k.move(t, bob, 42)
		wg.updateConnectedPeers(t.Context())
		reads := 0
		wg.manager.client = &fakeWGClient{deviceFn: func(s string) (*wgtypes.Device, error) {
			reads++
			if fail && reads == 1 {
				return nil, errors.New("temporary read failure")
			}
			return k.Device(s)
		}, configureDeviceFn: func(s string, c wgtypes.Config) error {
			err := k.ConfigureDevice(s, c)
			if c.Peers[0].Remove && c.Peers[0].PublicKey.String() != bob {
				k.move(t, bob, 5)
			}
			return err
		}}
		// Reusing Alice forces an ordered commit before Bob's removal.
		err := wg.SyncUserBatch(t.Context(), []*common.User{{Email: "alice"}, {Email: "alice"}, {Email: "bob"}})
		if err != nil {
			t.Fatal(err)
		}
		got := wg.statsTracker.GetUsersStats(t.Context(), true).Stats
		if len(got) != 2 || reads < 2 {
			t.Fatalf("reads=%d stats=%v", reads, got)
		}
		for _, s := range got {
			if s.Name != "bob" || s.Value != 47 {
				t.Fatalf("wrong balance: %v", s)
			}
		}
		if len(wg.statsTracker.GetUsersStats(t.Context(), true).Stats) != 0 {
			t.Fatal("duplicate traffic")
		}
	}
}

func TestBatchDeferredGrantDrainsRevocations(t *testing.T) {
	for _, rotation := range []bool{false, true} {
		wg, k, a, _ := batchFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		users := []*common.User{counterTestUser("new", mustGeneratePublicKey(t), "10.74.0.4/32")}
		if rotation {
			users = append(users, counterTestUser("alice", mustGeneratePublicKey(t), "10.74.0.2/32"))
		} else {
			users = append(users, &common.User{Email: "alice"})
		}
		users = append(users, &common.User{Email: "bob"}, counterTestUser("later", mustGeneratePublicKey(t), "10.74.0.5/32"))
		if err := wg.SyncUserBatch(ctx, users); err != context.Canceled {
			t.Fatal(err)
		}
		want := 0
		if rotation {
			want = 1
			if p := wg.peerStore.GetByEmail("alice"); p == nil || p.PublicKey.String() != a {
				t.Fatal("rotation changed alice")
			}
			if k.peers[wg.peerStore.GetByEmail("alice").PublicKey] == nil {
				t.Fatal("original key missing")
			}
		}
		if len(k.peers) != want || wg.peerStore.GetByEmail("bob") != nil {
			t.Fatal("revocation skipped or grant applied")
		}
	}
}

func TestBatchDeadlineDuringSampling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wg, k, a, _ := batchFixture(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		wg.manager.client = &fakeWGClient{deviceFn: func(s string) (*wgtypes.Device, error) { <-ctx.Done(); return k.Device(s) }, configureDeviceFn: k.ConfigureDevice}
		err := wg.SyncUserBatch(ctx, []*common.User{counterTestUser("alice", mustGeneratePublicKey(t), "10.74.0.2/32"), {Email: "bob"}})
		if err != context.DeadlineExceeded || len(k.peers) != 1 || wg.peerStore.GetByEmail("alice").PublicKey.String() != a {
			t.Fatalf("err=%v peers=%v", err, k.peers)
		}
	})
}

func TestBatchFailureScope(t *testing.T) {
	for _, failure := range []error{nil, backend.UserRemovalError("rejected"), backend.RetryLater(errors.New("down")), errors.New("unsafe")} {
		wg, k, a, _ := batchFixture(t)
		first := counterTestUser("other", a, "10.74.0.8/32")
		if failure != nil {
			first = &common.User{Email: "alice"}
			wg.manager.client = &fakeWGClient{deviceFn: k.Device, configureDeviceFn: func(s string, c wgtypes.Config) error {
				if c.Peers[0].PublicKey.String() == a {
					return failure
				}
				return k.ConfigureDevice(s, c)
			}}
		}
		err := wg.SyncUserBatch(t.Context(), []*common.User{first, {Email: "bob"}})
		var validation backend.UserValidationError
		if failure == nil && !errors.As(err, &validation) || failure != nil && !errors.Is(err, failure) {
			t.Fatalf("failure=%v err=%v", failure, err)
		}
		_, recoverable := failure.(backend.UserRemovalError)
		if (wg.peerStore.GetByEmail("bob") == nil) != (failure == nil || recoverable) {
			t.Fatalf("wrong failure scope for %v", err)
		}
	}
}

func TestPeerStoreKeySwap(t *testing.T) {
	wg, _, a, b := batchFixture(t)
	if err := wg.UpdateUsers(t.Context(), []*common.User{counterTestUser("alice", b, "10.74.0.3/32"), counterTestUser("bob", a, "10.74.0.2/32")}); err != nil {
		t.Fatal(err)
	}
	for email, key := range map[string]string{"alice": b, "bob": a} {
		if p := wg.peerStore.GetByEmail(email); p == nil || p.PublicKey.String() != key || wg.peerStore.GetByKey(key).Email != email {
			t.Errorf("inconsistent ownership for %s", email)
		}
	}
}

func TestBatchIncompleteReadRetries(t *testing.T) {
	for _, fail := range []bool{false, true} {
		wg, k, a, b := batchFixture(t)
		k.move(t, a, 11)
		k.move(t, b, 17)
		reads := 0
		wg.manager.client = &fakeWGClient{configureDeviceFn: k.ConfigureDevice, deviceFn: func(name string) (*wgtypes.Device, error) {
			reads++
			if reads == 1 && fail {
				return nil, errors.New("read failed")
			}
			d, err := k.Device(name)
			if reads == 1 {
				d.Peers = d.Peers[:1]
			}
			return d, err
		}}
		if err := wg.SyncUserBatch(t.Context(), []*common.User{{Email: "alice"}, {Email: "bob"}}); err != nil {
			t.Fatal(err)
		}
		got := map[string]int64{}
		for _, s := range wg.statsTracker.GetUsersStats(t.Context(), true).Stats {
			if s.Type == "uplink" {
				got[s.Name] += s.Value
			}
		}
		if reads < 2 || got["alice"] != 11 || got["bob"] != 17 {
			t.Fatalf("reads=%d traffic=%v", reads, got)
		}
	}
}

func TestTransferRetriesLostFinalRead(t *testing.T) {
	wg, k, key, _ := batchFixture(t)
	k.move(t, key, 42)
	failed := false
	wg.manager.client = &fakeWGClient{configureDeviceFn: k.ConfigureDevice, deviceFn: func(name string) (*wgtypes.Device, error) {
		if !failed {
			failed = true
			return nil, errors.New("temporary read failure")
		}
		return k.Device(name)
	}}
	if err := wg.UpdateUsers(t.Context(), []*common.User{{Email: "alice"}, counterTestUser("carol", key, "10.74.0.2/32")}); err != nil {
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
	if got["alice"] != 42 || got["carol"] != 5 {
		t.Fatalf("traffic after transfer: %v", got)
	}
}

func TestTransferWithoutBaselineSeparatesCounters(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		wg, k, key, _ := batchFixture(t)
		k.move(t, key, 40)
		wg.updateConnectedPeers(t.Context())
		k.move(t, key, 2)
		ctx, cancel := context.WithCancel(t.Context())
		reads := 0
		wg.manager.client = &fakeWGClient{
			configureDeviceFn: func(string, wgtypes.Config) error {
				t.Fatal("ownership-only transfer attempted a kernel update")
				return nil
			},
			deviceFn: func(string) (*wgtypes.Device, error) {
				reads++
				if canceled {
					cancel()
				}
				return nil, errors.New("device unavailable")
			},
		}
		users := []*common.User{{Email: "alice"}, counterTestUser("carol", key, "10.74.0.2/32")}
		err := wg.UpdateUsers(ctx, users)
		cancel()
		if !backend.IsRetryLater(err) || reads != 2 || wg.peerStore.GetByEmail("alice") == nil || wg.peerStore.GetByEmail("carol") != nil {
			t.Fatalf("reads=%d peers=%v err=%v", reads, wg.peerStore.GetAll(), err)
		}
		wg.manager.client = k
		if err := wg.UpdateUsers(t.Context(), users); err != nil {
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
		if got["alice"] != 42 || got["carol"] != 5 {
			t.Fatalf("traffic after transfer: %v", got)
		}
	}
}

func TestDeferredTransferKeepsRotationAndAppliesRevocation(t *testing.T) {
	wg, k, key, _ := batchFixture(t)
	wg.manager.client = &fakeWGClient{configureDeviceFn: k.ConfigureDevice, deviceFn: func(string) (*wgtypes.Device, error) {
		return nil, errors.New("device unavailable")
	}}
	err := wg.UpdateUsers(t.Context(), []*common.User{
		counterTestUser("alice", mustGeneratePublicKey(t), "10.74.0.4/32"),
		counterTestUser("carol", key, "10.74.0.2/32"),
		{Email: "bob"},
	})
	if !backend.IsRetryLater(err) || len(k.peers) != 1 || wg.peerStore.GetByEmail("bob") != nil || wg.peerStore.GetByEmail("carol") != nil {
		t.Fatalf("peers=%v err=%v", wg.peerStore.GetAll(), err)
	}
	if peer := wg.peerStore.GetByEmail("alice"); peer == nil || peer.PublicKey.String() != key || k.peers[peer.PublicKey] == nil {
		t.Fatal("lost original peer")
	}
}

func TestBatchCancellationStillNarrowsPolicy(t *testing.T) {
	wg, _, a, _ := batchFixture(t)
	if err := wg.SyncUser(t.Context(), counterTestUser("alice", a, "10.74.0.0/25")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := wg.SyncUserBatch(ctx, []*common.User{
		counterTestUser("new", mustGeneratePublicKey(t), "10.74.0.4/32"),
		counterTestUser("alice", a, "10.74.0.2/32"),
		{Email: "bob"},
	})
	if err != context.Canceled || wg.peerStore.GetByEmail("new") != nil || wg.peerStore.GetByEmail("bob") != nil {
		t.Fatalf("err=%v peers=%v", err, wg.peerStore.GetAll())
	}
	if p := wg.peerStore.GetByEmail("alice"); p == nil || len(p.AllowedIPs) != 1 || p.AllowedIPs[0].String() != "10.74.0.2/32" {
		t.Fatalf("policy not narrowed: %+v", p)
	}
}

func TestCanceledExpansionRetainsUnreadCountersWithoutAccess(t *testing.T) {
	wg, k, key, _ := batchFixture(t)
	k.move(t, key, 42)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	disabled := false
	wg.manager.client = &fakeWGClient{
		deviceFn: func(string) (*wgtypes.Device, error) { return nil, errors.New("read unavailable") },
		configureDeviceFn: func(name string, cfg wgtypes.Config) error {
			for _, p := range cfg.Peers {
				if p.PublicKey.String() == key {
					disabled = p.UpdateOnly && p.ReplaceAllowedIPs && len(p.AllowedIPs) == 0 && p.PresharedKey != nil && !p.Remove
				}
			}
			return k.ConfigureDevice(name, cfg)
		},
	}
	next := counterTestUser("carol", key, "10.74.0.4/32")
	err := wg.UpdateUsers(ctx, []*common.User{{Email: "alice"}, next})
	if err != context.Canceled || !disabled || wg.peerStore.GetByEmail("alice") != nil || wg.peerStore.GetByEmail("carol") != nil {
		t.Fatalf("disabled=%v peers=%v err=%v", disabled, wg.peerStore.GetAll(), err)
	}
	if err := wg.UpdateUsers(t.Context(), []*common.User{next, {Email: "bob"}}); !backend.IsRetryLater(err) {
		t.Fatalf("key reused before recovery: %v", err)
	}
	if wg.peerStore.GetByEmail("bob") != nil || len(k.peers) != 1 {
		t.Fatal("blocked key reuse prevented an unrelated revocation")
	}
	wg.manager.client = k
	wg.updateConnectedPeers(t.Context())
	if len(wg.pendingCounters) != 0 || len(k.peers) != 0 {
		t.Fatal("disabled peer not cleaned up")
	}
	if err := wg.SyncUser(t.Context(), next); err != nil {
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
	if got["alice"] != 42 || got["carol"] != 5 {
		t.Fatalf("wrong balances: %v", got)
	}
}

func TestPendingCleanupReconcilesPartialRemoval(t *testing.T) {
	for _, lostRead := range []bool{false, true} {
		k := newCounterKernel()
		wg := newCounterTestWG(t, k)
		wg.pendingCounters = make(map[wgtypes.Key]string)
		for i := range 70 {
			key := wgtypes.Key{byte(i + 1)}
			k.peers[key] = &wgtypes.Peer{PublicKey: key, ReceiveBytes: 7, LastHandshakeTime: time.Now()}
			wg.pendingCounters[key] = key.String()
		}
		calls := 0
		wg.manager.client = &fakeWGClient{deviceFn: func(name string) (*wgtypes.Device, error) {
			if lostRead && calls == 2 {
				return nil, errors.New("lost readback")
			}
			return k.Device(name)
		}, configureDeviceFn: func(name string, cfg wgtypes.Config) error {
			calls++
			if len(cfg.Peers) > 32 {
				t.Fatalf("unbounded removal of %d keys", len(cfg.Peers))
			}
			if calls == 2 {
				cfg.Peers = cfg.Peers[:3]
				if err := k.ConfigureDevice(name, cfg); err != nil {
					return err
				}
				return errors.New("partial write")
			}
			return k.ConfigureDevice(name, cfg)
		}}
		if err := wg.finishRevokedPeers(t.Context()); !backend.IsRetryLater(err) {
			t.Fatalf("expected retry, got %v", err)
		}
		want := 35
		if lostRead {
			want = 38
		}
		if len(wg.pendingCounters) != want || len(k.peers) != 35 {
			t.Fatalf("pending=%d kernel=%d", len(wg.pendingCounters), len(k.peers))
		}
		first := wg.statsTracker.GetUsersStats(t.Context(), true).Stats
		if len(first) != 70 {
			t.Fatalf("got %d balances", len(first))
		}
		wg.manager.client = k
		if err := wg.finishRevokedPeers(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(wg.pendingCounters) != 0 || len(k.peers) != 0 || len(wg.statsTracker.GetUsersStats(t.Context(), true).Stats) != 0 {
			t.Fatal("cleanup failed or double counted")
		}
	}
}

func TestPendingCleanupMissingOrLostReply(t *testing.T) {
	for _, missing := range []bool{false, true} {
		k := newCounterKernel()
		wg := newCounterTestWG(t, k)
		key := wgtypes.Key{1}
		wg.pendingCounters = map[wgtypes.Key]string{key: "alice"}
		if !missing {
			k.peers[key] = &wgtypes.Peer{PublicKey: key, ReceiveBytes: 9, LastHandshakeTime: time.Now()}
		}
		wg.manager.client = &fakeWGClient{deviceFn: k.Device, configureDeviceFn: func(name string, cfg wgtypes.Config) error {
			if err := k.ConfigureDevice(name, cfg); err != nil {
				return err
			}
			return errors.New("reply lost")
		}}
		if err := wg.finishRevokedPeers(t.Context()); err != nil || len(wg.pendingCounters) != 0 {
			t.Fatalf("pending=%v err=%v", wg.pendingCounters, err)
		}
		if !missing {
			got := wg.statsTracker.GetUsersStats(t.Context(), true).Stats
			if len(got) != 1 || got[0].Value != 9 {
				t.Fatal(got)
			}
		}
		wg.manager.client = k
		if err := wg.Restart(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDeferredRotationPreservesOldPeer(t *testing.T) {
	for _, full := range []bool{false, true} {
		wg, k, a, _ := batchFixture(t)
		c := mustGeneratePublicKey(t)
		if err := wg.SyncUser(t.Context(), counterTestUser("carol", c, "10.74.0.128/25")); err != nil {
			t.Fatal(err)
		}
		next := mustGeneratePublicKey(t)
		pending := dummyKey(next)
		k.peers[pending] = &wgtypes.Peer{PublicKey: pending}
		wg.pendingCounters = map[wgtypes.Key]string{pending: "former"}
		wg.manager.client = &fakeWGClient{deviceFn: func(string) (*wgtypes.Device, error) { return nil, errors.New("unavailable") }, configureDeviceFn: k.ConfigureDevice}
		users := []*common.User{counterTestUser("alice", next, "10.74.0.2/32"), {Email: "bob"}, counterTestUser("carol", c, "10.74.0.130/32")}
		syncUsers := wg.UpdateUsers
		if full {
			syncUsers = wg.SyncUsers
		}
		if err := syncUsers(t.Context(), users); !backend.IsRetryLater(err) {
			t.Fatal(err)
		}
		if p := wg.peerStore.GetByEmail("alice"); p == nil || p.PublicKey.String() != a || k.peers[p.PublicKey] == nil {
			t.Fatal("original peer removed during deferred rotation")
		}
		if wg.peerStore.GetByEmail("bob") != nil || wg.peerStore.GetByEmail("carol").AllowedIPs[0].String() != "10.74.0.130/32" {
			t.Fatal("revocation or reduction skipped")
		}
		wg.manager.client = k
		if err := syncUsers(t.Context(), users); err != nil {
			t.Fatal(err)
		}
		if wg.peerStore.GetByEmail("alice").PublicKey != pending || len(k.peers) != 2 {
			t.Fatal("rotation retry failed")
		}
	}
}

// The peer store can list a key the kernel no longer has, after a partial
// netlink write or an interface recreated outside the node. A successful
// device dump without the key proves its counters are gone, so a transfer
// must not wait for a final read that can never happen.
func TestTransferOfKeyMissingFromKernel(t *testing.T) {
	// Keeping the address makes the transfer ownership-only, which sends no
	// peer config unless the missing peer is reinstalled.
	for _, ip := range []string{"10.74.0.2/32", "10.74.0.4/32"} {
		wg, k, key, _ := batchFixture(t)
		k.move(t, key, 42)
		wg.updateConnectedPeers(t.Context())
		parsed, err := wgtypes.ParseKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := k.ConfigureDevice(wg.config.InterfaceName, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: parsed, Remove: true}}}); err != nil {
			t.Fatal(err)
		}

		users := []*common.User{{Email: "alice"}, counterTestUser("carol", key, ip)}
		if err := wg.UpdateUsers(t.Context(), users); err != nil {
			t.Fatalf("%s: transfer: %v", ip, err)
		}
		if peer := wg.peerStore.GetByEmail("carol"); peer == nil || peer.PublicKey != parsed || wg.peerStore.GetByEmail("alice") != nil {
			t.Fatalf("%s: peers after transfer: %v", ip, wg.peerStore.GetAll())
		}
		device, err := k.Device(wg.config.InterfaceName)
		if err != nil {
			t.Fatal(err)
		}
		installed := false
		for _, peer := range device.Peers {
			installed = installed || peer.PublicKey == parsed
		}
		if !installed {
			t.Fatalf("%s: transferred peer is not in the kernel", ip)
		}

		// The re-added peer counts from zero, even past the old counter.
		k.move(t, key, 50)
		wg.updateConnectedPeers(t.Context())
		got := map[string]int64{}
		for _, s := range wg.statsTracker.GetUsersStats(t.Context(), true).Stats {
			if s.Type == "uplink" {
				got[s.Name] += s.Value
			}
		}
		if got["alice"] != 42 || got["carol"] != 50 {
			t.Fatalf("%s: traffic after transfer: %v", ip, got)
		}
	}
}

// A single device dump that omits a pending peer must not retire it: the
// revoked peer would stay installed while its pending state was cleared.
func TestPendingCleanupConfirmsAbsenceWithSecondDump(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		inKernel, readFail, cancel bool
	}{
		{name: "omitted once", inKernel: true},
		{name: "really gone"},
		{name: "confirming read fails", inKernel: true, readFail: true},
		{name: "canceled before confirming", inKernel: true, cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newCounterKernel()
			wg := newCounterTestWG(t, k)
			key := wgtypes.Key{1}
			if tc.inKernel {
				k.peers[key] = &wgtypes.Peer{PublicKey: key, ReceiveBytes: 7, LastHandshakeTime: time.Now()}
			}
			wg.pendingCounters = map[wgtypes.Key]string{key: "alice"}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reads := 0
			wg.manager.client = &fakeWGClient{configureDeviceFn: k.ConfigureDevice, deviceFn: func(name string) (*wgtypes.Device, error) {
				reads++
				d, err := k.Device(name)
				switch {
				case reads == 1:
					d.Peers = nil // the first dump omits every peer
					if tc.cancel {
						cancel()
					}
				case reads == 2 && tc.readFail:
					return nil, errors.New("read failed")
				}
				return d, err
			}}

			err := wg.finishRevokedPeers(ctx)
			if tc.cancel {
				if !backend.IsRetryLater(err) || reads != 1 || len(wg.pendingCounters) != 1 || len(k.peers) != 1 {
					t.Fatalf("err=%v reads=%d pending=%d kernel=%d", err, reads, len(wg.pendingCounters), len(k.peers))
				}
				return
			}
			if tc.readFail {
				if !backend.IsRetryLater(err) || len(wg.pendingCounters) != 1 || len(k.peers) != 1 {
					t.Fatalf("err=%v pending=%d kernel=%d", err, len(wg.pendingCounters), len(k.peers))
				}
				return
			}
			if err != nil || reads != 2 || len(wg.pendingCounters) != 0 || len(k.peers) != 0 {
				t.Fatalf("err=%v reads=%d pending=%d kernel=%d", err, reads, len(wg.pendingCounters), len(k.peers))
			}
			var got int64
			for _, s := range wg.statsTracker.GetUsersStats(t.Context(), true).Stats {
				if s.Name == "alice" && s.Type == "downlink" {
					got += s.Value
				}
			}
			if tc.inKernel && got != 7 {
				t.Fatalf("final counters of the revoked peer: %d", got)
			}
		})
	}
}

// The kernel applies a batch in order and stops at the first entry it
// rejects. What it applied before that must be recorded, so restoring the
// old state later is not mistaken for a no-op.
func TestBatchWriteFailureRecordsAppliedPrefix(t *testing.T) {
	wg, k, a, b := batchFixture(t)
	rotated := mustGeneratePublicKey(t)
	wg.manager.client = &fakeWGClient{deviceFn: k.Device, configureDeviceFn: func(s string, c wgtypes.Config) error {
		for i, peer := range c.Peers {
			if peer.PublicKey.String() == b {
				c.Peers = c.Peers[:i]
				_ = k.ConfigureDevice(s, c)
				return errors.New("bob rejected")
			}
		}
		return k.ConfigureDevice(s, c)
	}}

	err := wg.SyncUserBatch(t.Context(), []*common.User{counterTestUser("alice", rotated, "10.74.0.2/32"), {Email: "bob"}})
	if err == nil || backend.IsUserSyncError(err) {
		t.Fatalf("bob's rejection must stop the stream: %v", err)
	}
	if peer := wg.peerStore.GetByEmail("alice"); peer == nil || peer.PublicKey.String() != rotated {
		t.Fatalf("alice's applied rotation was not recorded: %+v", peer)
	}
	if peer := wg.peerStore.GetByEmail("bob"); peer == nil || peer.PublicKey.String() != b {
		t.Fatalf("bob was never removed and must stay recorded: %+v", peer)
	}
	oldKey, _ := wgtypes.ParseKey(a)
	newKey, _ := wgtypes.ParseKey(rotated)
	if _, ok := k.peers[oldKey]; ok || k.peers[newKey] == nil {
		t.Fatalf("kernel: old present=%v new present=%v", k.peers[oldKey] != nil, k.peers[newKey] != nil)
	}

	// Restoring alice's old key must reach the kernel.
	wg.manager.client = k
	if err := wg.UpdateUsers(t.Context(), []*common.User{counterTestUser("alice", a, "10.74.0.2/32")}); err != nil {
		t.Fatal(err)
	}
	if k.peers[oldKey] == nil || k.peers[newKey] != nil {
		t.Fatalf("restore: old present=%v new present=%v", k.peers[oldKey] != nil, k.peers[newKey] != nil)
	}
}

// A transfer deferred for unreadable counters must still enforce a narrower
// policy for the key, and record it so restoring the old one reaches the kernel.
func TestDeferredTransferEnforcesNarrowerPolicy(t *testing.T) {
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	key := mustGeneratePublicKey(t)
	alice := counterTestUser("alice", key, "10.74.0.2/32")
	alice.Proxies.Wireguard.PeerIps = append(alice.Proxies.Wireguard.PeerIps, "10.74.0.5/32")
	if err := wg.UpdateUsers(t.Context(), []*common.User{alice}); err != nil {
		t.Fatal(err)
	}
	parsed, _ := wgtypes.ParseKey(key)
	var written [][]net.IPNet
	wg.manager.client = &fakeWGClient{configureDeviceFn: func(s string, c wgtypes.Config) error {
		for _, peer := range c.Peers {
			if peer.PublicKey == parsed && peer.ReplaceAllowedIPs && !peer.Remove {
				written = append(written, peer.AllowedIPs)
			}
		}
		return k.ConfigureDevice(s, c)
	}, deviceFn: func(string) (*wgtypes.Device, error) {
		return nil, errors.New("device unavailable")
	}}

	err := wg.UpdateUsers(t.Context(), []*common.User{{Email: "alice"}, counterTestUser("carol", key, "10.74.0.2/32")})
	if !backend.IsRetryLater(err) {
		t.Fatalf("transfer must be deferred: %v", err)
	}
	if len(written) != 1 || len(written[0]) != 1 || written[0][0].String() != "10.74.0.2/32" {
		t.Fatalf("narrower policy not enforced: %v", written)
	}
	peer := wg.peerStore.GetByEmail("alice")
	if peer == nil || peer.PublicKey != parsed || len(peer.AllowedIPs) != 1 || wg.peerStore.GetByEmail("carol") != nil || k.peers[parsed] == nil {
		t.Fatalf("deferred owner must keep the key with the narrowed policy: %+v", peer)
	}

	// Restoring alice's broader policy is a real change, not a no-op.
	written = nil
	if err := wg.UpdateUsers(t.Context(), []*common.User{alice}); err != nil {
		t.Fatal(err)
	}
	if len(written) != 1 || len(written[0]) != 2 {
		t.Fatalf("restored policy not written: %v", written)
	}
}

// Cancellation defers a coupled swap whose other half widens a key. The
// half that only narrows must still be enforced.
func TestCanceledCoupledSwapEnforcesNarrowerHalf(t *testing.T) {
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	k1, k2 := mustGeneratePublicKey(t), mustGeneratePublicKey(t)
	alice := counterTestUser("alice", k1, "10.74.0.2/32")
	alice.Proxies.Wireguard.PeerIps = append(alice.Proxies.Wireguard.PeerIps, "10.74.0.5/32")
	if err := wg.UpdateUsers(t.Context(), []*common.User{alice, counterTestUser("bob", k2, "10.74.0.3/32")}); err != nil {
		t.Fatal(err)
	}
	p1, _ := wgtypes.ParseKey(k1)
	p2, _ := wgtypes.ParseKey(k2)
	written := map[wgtypes.Key][]net.IPNet{}
	wg.manager.client = &fakeWGClient{deviceFn: k.Device, configureDeviceFn: func(s string, c wgtypes.Config) error {
		for _, peer := range c.Peers {
			if !peer.Remove {
				written[peer.PublicKey] = peer.AllowedIPs
			}
		}
		return k.ConfigureDevice(s, c)
	}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	widened := counterTestUser("alice", k2, "10.74.0.3/32")
	widened.Proxies.Wireguard.PeerIps = append(widened.Proxies.Wireguard.PeerIps, "10.74.0.4/32")
	err := wg.UpdateUsers(ctx, []*common.User{counterTestUser("bob", k1, "10.74.0.2/32"), widened})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
	if got := written[p1]; len(got) != 1 || got[0].String() != "10.74.0.2/32" {
		t.Fatalf("narrower half not enforced: %v", written)
	}
	if _, ok := written[p2]; ok {
		t.Fatalf("widening must wait: %v", written)
	}
	if peer := wg.peerStore.GetByEmail("alice"); peer == nil || peer.PublicKey != p1 || len(peer.AllowedIPs) != 1 {
		t.Fatalf("alice must keep her key with the narrowed policy: %+v", peer)
	}
	if peer := wg.peerStore.GetByEmail("bob"); peer == nil || peer.PublicKey != p2 {
		t.Fatalf("bob must keep his key: %+v", peer)
	}
}

// A request that lists a kept prefix twice is still a narrowing.
func TestDeferredNarrowingCountsDistinctPrefixes(t *testing.T) {
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	key := mustGeneratePublicKey(t)
	alice := counterTestUser("alice", key, "10.74.0.2/32")
	alice.Proxies.Wireguard.PeerIps = append(alice.Proxies.Wireguard.PeerIps, "10.74.0.5/32")
	if err := wg.UpdateUsers(t.Context(), []*common.User{alice}); err != nil {
		t.Fatal(err)
	}
	wg.manager.client = &fakeWGClient{configureDeviceFn: k.ConfigureDevice, deviceFn: func(string) (*wgtypes.Device, error) {
		return nil, errors.New("device unavailable")
	}}
	carol := counterTestUser("carol", key, "10.74.0.2/32")
	carol.Proxies.Wireguard.PeerIps = append(carol.Proxies.Wireguard.PeerIps, "10.74.0.2/32")
	if err := wg.UpdateUsers(t.Context(), []*common.User{{Email: "alice"}, carol}); !backend.IsRetryLater(err) {
		t.Fatalf("transfer must be deferred: %v", err)
	}
	if peer := wg.peerStore.GetByEmail("alice"); peer == nil || len(peer.AllowedIPs) == 0 || peer.AllowedIPs[len(peer.AllowedIPs)-1].String() != "10.74.0.2/32" {
		t.Fatalf("duplicate prefix hid the narrowing: %+v", peer)
	}
}

// When the narrowing write fails, record it only if the device shows it applied.
func TestFailedNarrowingRecordsWhatTheDeviceShows(t *testing.T) {
	writeErr := errors.New("netlink write failed")
	for _, applied := range []bool{true, false} {
		k := newCounterKernel()
		wg := newCounterTestWG(t, k)
		k1, k2 := mustGeneratePublicKey(t), mustGeneratePublicKey(t)
		alice := counterTestUser("alice", k1, "10.74.0.2/32")
		alice.Proxies.Wireguard.PeerIps = append(alice.Proxies.Wireguard.PeerIps, "10.74.0.5/32")
		if err := wg.UpdateUsers(t.Context(), []*common.User{alice, counterTestUser("bob", k2, "10.74.0.3/32")}); err != nil {
			t.Fatal(err)
		}
		p1, _ := wgtypes.ParseKey(k1)
		live := map[wgtypes.Key][]net.IPNet{p1: {{IP: net.IPv4(10, 74, 0, 2).To4(), Mask: net.CIDRMask(32, 32)}, {IP: net.IPv4(10, 74, 0, 5).To4(), Mask: net.CIDRMask(32, 32)}}}
		wg.manager.client = &fakeWGClient{configureDeviceFn: func(s string, c wgtypes.Config) error {
			for _, peer := range c.Peers {
				if peer.PublicKey == p1 && peer.UpdateOnly {
					if applied {
						live[p1] = peer.AllowedIPs
					}
					return writeErr
				}
			}
			return k.ConfigureDevice(s, c)
		}, deviceFn: func(s string) (*wgtypes.Device, error) {
			d, err := k.Device(s)
			for i := range d.Peers {
				d.Peers[i].AllowedIPs = live[d.Peers[i].PublicKey]
			}
			return d, err
		}}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		widened := counterTestUser("alice", k2, "10.74.0.3/32")
		widened.Proxies.Wireguard.PeerIps = append(widened.Proxies.Wireguard.PeerIps, "10.74.0.4/32")
		// The request is canceled, so only the write error proves it propagated.
		if err := wg.UpdateUsers(ctx, []*common.User{counterTestUser("bob", k1, "10.74.0.2/32"), widened}); !errors.Is(err, writeErr) {
			t.Fatalf("write failure must be reported: %v", err)
		}
		want := map[string]struct{}{"10.74.0.2/32": {}, "10.74.0.5/32": {}}
		if applied {
			want = map[string]struct{}{"10.74.0.2/32": {}}
		}
		peer := wg.peerStore.GetByEmail("alice")
		if peer == nil || peer.PublicKey != p1 || len(peer.AllowedIPs) != len(want) {
			t.Fatalf("applied=%v: recorded %+v", applied, peer)
		}
		// The fixture has no duplicate prefixes, so the recorded set must
		// match want exactly in both directions.
		got := prefixSet(peer.AllowedIPs)
		if len(got) != len(want) {
			t.Fatalf("applied=%v: recorded %v, want %v", applied, peer.AllowedIPs, want)
		}
		for prefix := range want {
			if _, ok := got[prefix]; !ok {
				t.Fatalf("applied=%v: missing prefix %s in %+v", applied, prefix, peer.AllowedIPs)
			}
		}
	}
}

// A failed narrowing must not leave a record that hides the device state: a
// replay of the predecessor's policy has to reach the kernel whether the
// write cleared the key's networks or the device could not be read back.
func TestFailedNarrowingReplayRewritesPredecessor(t *testing.T) {
	writeErr := errors.New("netlink write failed")
	for _, mode := range []string{"cleared", "unreadable"} {
		k := newCounterKernel()
		wg := newCounterTestWG(t, k)
		k1, k2 := mustGeneratePublicKey(t), mustGeneratePublicKey(t)
		alice := counterTestUser("alice", k1, "10.74.0.2/32")
		alice.Proxies.Wireguard.PeerIps = append(alice.Proxies.Wireguard.PeerIps, "10.74.0.5/32")
		bob := counterTestUser("bob", k2, "10.74.0.3/32")
		if err := wg.UpdateUsers(t.Context(), []*common.User{alice, bob}); err != nil {
			t.Fatal(err)
		}
		p1, _ := wgtypes.ParseKey(k1)
		failed := false
		wg.manager.client = &fakeWGClient{configureDeviceFn: func(s string, c wgtypes.Config) error {
			for _, peer := range c.Peers {
				if peer.PublicKey == p1 && peer.UpdateOnly {
					failed = true
					return writeErr
				}
			}
			return k.ConfigureDevice(s, c)
		}, deviceFn: func(s string) (*wgtypes.Device, error) {
			if failed && mode == "unreadable" {
				return nil, errors.New("read unavailable")
			}
			d, err := k.Device(s)
			for i := range d.Peers {
				if failed && d.Peers[i].PublicKey == p1 {
					d.Peers[i].AllowedIPs = nil
				}
			}
			return d, err
		}}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		widened := counterTestUser("alice", k2, "10.74.0.3/32")
		widened.Proxies.Wireguard.PeerIps = append(widened.Proxies.Wireguard.PeerIps, "10.74.0.4/32")
		if err := wg.UpdateUsers(ctx, []*common.User{counterTestUser("bob", k1, "10.74.0.2/32"), widened}); !errors.Is(err, writeErr) {
			t.Fatalf("%s: write failure must be reported: %v", mode, err)
		}

		var rewritten []net.IPNet
		wg.manager.client = &fakeWGClient{configureDeviceFn: func(s string, c wgtypes.Config) error {
			for _, peer := range c.Peers {
				if peer.PublicKey == p1 && !peer.Remove && peer.ReplaceAllowedIPs {
					rewritten = peer.AllowedIPs
				}
			}
			return k.ConfigureDevice(s, c)
		}, deviceFn: k.Device}
		if err := wg.UpdateUsers(t.Context(), []*common.User{alice, bob}); err != nil {
			t.Fatalf("%s: replay: %v", mode, err)
		}
		if got := prefixSet(rewritten); len(got) != 2 || len(rewritten) != 2 {
			t.Fatalf("%s: replay did not restore the predecessor's networks: %v", mode, rewritten)
		}
		for _, prefix := range []string{"10.74.0.2/32", "10.74.0.5/32"} {
			if _, ok := prefixSet(rewritten)[prefix]; !ok {
				t.Fatalf("%s: replay wrote %v, missing %s", mode, rewritten, prefix)
			}
		}
		if len(wg.unverifiedPeers) != 0 {
			t.Fatalf("%s: key still unverified after a successful rewrite", mode)
		}
		rewritten = nil
		if err := wg.UpdateUsers(t.Context(), []*common.User{alice, bob}); err != nil || rewritten != nil {
			t.Fatalf("%s: verified replay should be a no-op: wrote %v, err %v", mode, rewritten, err)
		}
	}
}

// Rewriting an unverified key the kernel lost re-creates it with zero
// counters. The key is sampled first, so its traffic counts from zero while
// its pending balance is kept; without a sample it is only updated in place
// and stays unverified until a sample succeeds.
func TestUnverifiedPeerRecreatedCountsFromZero(t *testing.T) {
	for _, readFails := range []bool{false, true} {
		wg, k, key, bob := batchFixture(t)
		parsed, err := wgtypes.ParseKey(key)
		if err != nil {
			t.Fatal(err)
		}
		k.move(t, key, 100)
		wg.updateConnectedPeers(t.Context())
		if err := k.ConfigureDevice(wg.config.InterfaceName, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: parsed, Remove: true}}}); err != nil {
			t.Fatal(err)
		}
		wg.unverifiedPeers = map[wgtypes.Key]struct{}{parsed: {}}
		users := []*common.User{counterTestUser("alice", key, "10.74.0.2/32"), counterTestUser("bob", bob, "10.74.0.3/32")}

		if readFails {
			wg.manager.client = &fakeWGClient{
				deviceFn: func(string) (*wgtypes.Device, error) { return nil, errors.New("read unavailable") },
				// Like the kernel, an update-only config skips a missing peer.
				configureDeviceFn: func(name string, cfg wgtypes.Config) error {
					peers := cfg.Peers[:0:0]
					k.mu.Lock()
					for _, p := range cfg.Peers {
						if _, exists := k.peers[p.PublicKey]; p.UpdateOnly && !exists {
							continue
						}
						peers = append(peers, p)
					}
					k.mu.Unlock()
					cfg.Peers = peers
					return k.ConfigureDevice(name, cfg)
				},
			}
			if err := wg.UpdateUsers(t.Context(), users); !backend.IsRetryLater(err) {
				t.Fatalf("unconfirmed restoration reported as %v, want retry later", err)
			}
			if _, recreated := k.peers[parsed]; recreated {
				t.Fatal("unsampled rewrite re-created a lost peer")
			}
			if _, still := wg.unverifiedPeers[parsed]; !still {
				t.Fatal("update-only rewrite cleared the unverified mark")
			}
			wg.manager.client = k
		}
		if err := wg.UpdateUsers(t.Context(), users); err != nil {
			t.Fatal(err)
		}
		if _, recreated := k.peers[parsed]; !recreated {
			t.Fatalf("readFails=%v: lost unverified peer was not re-created", readFails)
		}
		if len(wg.unverifiedPeers) != 0 {
			t.Fatalf("readFails=%v: key still unverified", readFails)
		}
		// Past the old counter, so only a counter reset counts it correctly.
		k.move(t, key, 150)
		wg.updateConnectedPeers(t.Context())
		got := map[string]int64{}
		for _, s := range wg.statsTracker.GetUsersStats(t.Context(), true).Stats {
			if s.Type == "uplink" {
				got[s.Name] += s.Value
			}
		}
		if got["alice"] != 250 {
			t.Fatalf("readFails=%v: traffic after re-creation: %v", readFails, got)
		}
	}
}

// When confirming one pending peer's absence fails, the final counters
// already read for the others are still recorded.
func TestPendingCleanupKeepsSamplesWhenConfirmationFails(t *testing.T) {
	k := newCounterKernel()
	wg := newCounterTestWG(t, k)
	present, gone := wgtypes.Key{1}, wgtypes.Key{2}
	k.peers[present] = &wgtypes.Peer{PublicKey: present, ReceiveBytes: 7, LastHandshakeTime: time.Now()}
	wg.pendingCounters = map[wgtypes.Key]string{present: "alice", gone: "bob"}
	reads := 0
	wg.manager.client = &fakeWGClient{configureDeviceFn: k.ConfigureDevice, deviceFn: func(name string) (*wgtypes.Device, error) {
		reads++
		if reads == 2 {
			return nil, errors.New("read failed")
		}
		return k.Device(name)
	}}

	err := wg.finishRevokedPeers(t.Context())
	if !backend.IsRetryLater(err) || reads != 2 || len(wg.pendingCounters) != 2 {
		t.Fatalf("err=%v reads=%d pending=%d", err, reads, len(wg.pendingCounters))
	}
	var got int64
	for _, s := range wg.statsTracker.GetUsersStats(t.Context(), true).Stats {
		if s.Name == "alice" && s.Type == "downlink" {
			got += s.Value
		}
	}
	if got != 7 {
		t.Fatalf("final counters read before the failed confirmation: %d", got)
	}
}
