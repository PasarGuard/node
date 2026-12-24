package stats

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

func updateSample(tracker *Tracker, publicKey, email string, rx, tx int64, endpointIP string) {
	tracker.UpdateStatsBatch([]Sample{
		{
			PublicKey:  publicKey,
			Email:      email,
			Rx:         rx,
			Tx:         tx,
			EndpointIP: endpointIP,
		},
	})
}

func TestStatsTracker_GetStats(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	updateSample(tracker, "key1", "user@example.com", 1000, 2000, "1.2.3.4")

	resp := tracker.GetStats(ctx, []string{"key1"}, false)
	if len(resp.Stats) != 2 {
		t.Fatalf("Expected 2 stats, got %d", len(resp.Stats))
	}

	for _, s := range resp.Stats {
		if s.Type == "uplink" && s.Value != 1000 {
			t.Errorf("Expected rx=1000, got %d", s.Value)
		}
		if s.Type == "downlink" && s.Value != 2000 {
			t.Errorf("Expected tx=2000, got %d", s.Value)
		}
	}
}

func TestStatsTracker_GetStatsReset(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	updateSample(tracker, "key1", "user@example.com", 1000, 2000, "1.2.3.4")
	updateSample(tracker, "key1", "user@example.com", 2000, 4000, "1.2.3.4")

	resp := tracker.GetStats(ctx, []string{"key1"}, true)
	for _, s := range resp.Stats {
		if s.Type == "uplink" && s.Value != 2000 {
			t.Errorf("Expected rx=2000, got %d", s.Value)
		}
		if s.Type == "downlink" && s.Value != 4000 {
			t.Errorf("Expected tx=4000, got %d", s.Value)
		}
	}

	resp2 := tracker.GetStats(ctx, []string{"key1"}, false)
	for _, s := range resp2.Stats {
		if s.Value != 0 {
			t.Errorf("Expected 0 after reset, got %d", s.Value)
		}
	}
}

func TestStatsTracker_GetUsersStats(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	updateSample(tracker, "key1", "user1@example.com", 1000, 2000, "1.2.3.4")
	updateSample(tracker, "key2", "user2@example.com", 3000, 4000, "1.2.3.5")

	resp := tracker.GetUsersStats(ctx, false)
	if len(resp.Stats) != 4 {
		t.Fatalf("Expected 4 stats, got %d", len(resp.Stats))
	}
}

func TestStatsTracker_RemoveStatsMarksDeletedAndKeepsDeltaUntilReset(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	updateSample(tracker, "key1", "user@example.com", 1000, 2000, "1.2.3.4")
	entriesBefore := tracker.GetStatsEntries([]string{"key1"})
	if entriesBefore["key1"].LastActiveTime.IsZero() {
		t.Fatal("expected LastActiveTime to be set before removal")
	}

	tracker.RemoveStats("key1")

	entriesAfter := tracker.GetStatsEntries([]string{"key1"})
	entry, ok := entriesAfter["key1"]
	if !ok {
		t.Fatal("expected entry to remain after RemoveStats")
	}
	if !entry.IsDeleted {
		t.Fatal("expected entry to be marked deleted")
	}
	if !entry.LastActiveTime.IsZero() {
		t.Fatal("expected LastActiveTime to be cleared on RemoveStats")
	}

	resp := tracker.GetStats(ctx, []string{"key1"}, false)
	if len(resp.Stats) != 2 {
		t.Fatalf("expected stats to remain reportable until reset, got %d", len(resp.Stats))
	}
}

func TestStatsTracker_ClearAllStats(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	updateSample(tracker, "key1", "user1@example.com", 1000, 2000, "1.2.3.4")
	tracker.ClearAllStats()

	resp := tracker.GetUsersStats(ctx, false)
	if len(resp.Stats) != 0 {
		t.Errorf("Expected 0 stats after clear, got %d", len(resp.Stats))
	}
}

func TestStatsTracker_RemoveStatsEntryDeletedOnReset(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	updateSample(tracker, "key1", "user@example.com", 1000, 2000, "1.2.3.4")
	tracker.RemoveStats("key1")

	// Reset should include this peer's pending traffic and then delete the entry.
	resp := tracker.GetStats(ctx, []string{"key1"}, true)
	if len(resp.Stats) != 2 {
		t.Fatalf("expected 2 stats in reset response, got %d", len(resp.Stats))
	}

	entries := tracker.GetStatsEntries([]string{"key1"})
	if _, exists := entries["key1"]; exists {
		t.Fatal("expected deleted entry to be removed after reset")
	}
}

func TestStatsTracker_CleanupDeletedEntriesSafetyNet(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	updateSample(tracker, "key1", "user@example.com", 1000, 2000, "1.2.3.4")

	// First reset, so delta becomes zero.
	tracker.GetStats(ctx, []string{"key1"}, true)

	// Mark deleted with zero delta and remove through periodic cleanup.
	tracker.RemoveStats("key1")
	tracker.CleanupDeletedEntries()

	entries := tracker.GetStatsEntries([]string{"key1"})
	if _, exists := entries["key1"]; exists {
		t.Fatal("expected zero-delta deleted entry to be cleaned up")
	}
}

func TestStatsTracker_ZeroDeltaSkipping(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	// Initial usage
	updateSample(tracker, "key1", "user@example.com", 1000, 2000, "1.2.3.4")

	// Reset
	tracker.GetStats(ctx, []string{"key1"}, true)

	// No change
	resp := tracker.GetStats(ctx, []string{"key1"}, false)
	if len(resp.Stats) != 0 {
		t.Errorf("Expected 0 stats for zero delta, got %d", len(resp.Stats))
	}
}

func TestStatsTracker_RemoveStatsKeepsPendingDelta(t *testing.T) {
	tracker := New()
	updateSample(tracker, "key1", "user1@example.com", 1000, 2000, "1.2.3.4")
	tracker.RemoveStats("key1")

	if rx, tx := pullTotals(tracker); rx != 1000 || tx != 2000 {
		t.Fatalf("expected pending 1000/2000 after RemoveStats, got %d/%d", rx, tx)
	}
}

// A re-added key is a new kernel peer whose counters restarted at zero, so its first sample
// (100/200) is new traffic and is reported on top of the delta still pending from before the
// removal (1000/2000). This test used to expect only 1000/2000, which dropped those bytes.
func TestStatsTracker_ReaddAfterDeletePreservesPendingDelta(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	updateSample(tracker, "key1", "user1@example.com", 1000, 2000, "1.2.3.4")
	tracker.RemoveStats("key1")

	// Simulate a re-added key with restarted counters.
	updateSample(tracker, "key1", "user1@example.com", 100, 200, "1.2.3.4")

	resp := tracker.GetStats(ctx, []string{"key1"}, false)
	for _, s := range resp.Stats {
		if s.Type == "uplink" && s.Value != 1100 {
			t.Errorf("Expected pending plus new rx=1100, got %d", s.Value)
		}
		if s.Type == "downlink" && s.Value != 2200 {
			t.Errorf("Expected pending plus new tx=2200, got %d", s.Value)
		}
	}

	tracker.GetStats(ctx, []string{"key1"}, true)

	resp = tracker.GetStats(ctx, []string{"key1"}, false)
	if len(resp.Stats) != 0 {
		t.Errorf("Expected 0 stats after reset, got %d", len(resp.Stats))
	}
}

// pullTotals reads and resets every entry like the panel's usage job, returning rx/tx totals.
func pullTotals(tracker *Tracker) (rx, tx int64) {
	for _, s := range tracker.GetUsersStats(context.Background(), true).Stats {
		switch s.Type {
		case "uplink":
			rx += s.Value
		case "downlink":
			tx += s.Value
		}
	}
	return rx, tx
}

func TestStatsTracker_ReaddAfterReportedDeleteCountsNewTraffic(t *testing.T) {
	tracker := New()

	updateSample(tracker, "key1", "user1@example.com", 1000, 1000, "1.2.3.4")
	pullTotals(tracker)
	tracker.RemoveStats("key1") // nothing pending, entry kept until cleanup

	updateSample(tracker, "key1", "user1@example.com", 300, 400, "1.2.3.4")
	if rx, tx := pullTotals(tracker); rx != 300 || tx != 400 {
		t.Fatalf("expected the re-added peer's 300/400 to be reported, got %d/%d", rx, tx)
	}
}

// A counter that goes down without a mark (peer re-created outside the node's own syncs)
// is still a reset: keep what was pending and count the new counter in full.
func TestStatsTracker_CounterRollbackKeepsPendingAndNewTraffic(t *testing.T) {
	tracker := New()

	updateSample(tracker, "key1", "user1@example.com", 1000, 1000, "1.2.3.4")
	pullTotals(tracker)
	updateSample(tracker, "key1", "user1@example.com", 1500, 1600, "1.2.3.4")
	updateSample(tracker, "key1", "user1@example.com", 200, 300, "1.2.3.4")

	if rx, tx := pullTotals(tracker); rx != 700 || tx != 900 {
		t.Fatalf("expected pending 500/600 plus new 200/300, got %d/%d", rx, tx)
	}
}

// After a reset the new counter can pass the old one before the next sample, which looks like
// normal growth. Only an explicit mark from the backend can tell the two apart.
func TestStatsTracker_MarkCounterResetCountsNewCounterPastOldValue(t *testing.T) {
	tracker := New()

	updateSample(tracker, "key1", "user1@example.com", 1000, 1000, "1.2.3.4")
	pullTotals(tracker)
	updateSample(tracker, "key1", "user1@example.com", 1500, 1500, "1.2.3.4")

	tracker.MarkCounterReset([]string{"key1", "unknown"})
	if entries := tracker.GetStatsEntries([]string{"unknown"}); len(entries) != 0 {
		t.Fatal("MarkCounterReset must not create entries for unknown keys")
	}

	updateSample(tracker, "key1", "user1@example.com", 5000, 5000, "1.2.3.4")
	if rx, tx := pullTotals(tracker); rx != 5500 || tx != 5500 {
		t.Fatalf("expected pending 500 plus new 5000, got %d/%d", rx, tx)
	}
}

// Every byte a peer moves is reported exactly once across pulls, marked resets, unmarked
// rollbacks, repeated marks and remove/re-add, whatever order they come in.
func TestStatsTracker_CounterResetsReportEachByteOnce(t *testing.T) {
	tracker := New()
	var counter, moved, reported int64

	sample := func(add int64) {
		counter += add
		moved += add
		updateSample(tracker, "key1", "user1@example.com", counter, counter, "1.2.3.4")
	}
	pull := func() {
		rx, tx := pullTotals(tracker)
		if rx != tx {
			t.Fatalf("rx %d and tx %d diverged", rx, tx)
		}
		reported += rx
	}
	reset := func() { counter = 0 }

	sample(1000)
	pull()
	sample(500)
	reset()
	tracker.MarkCounterReset([]string{"key1"})
	pull()
	sample(200)
	sample(0)
	pull()
	pull()
	sample(250)
	reset()
	tracker.MarkCounterReset([]string{"key1"})
	tracker.MarkCounterReset([]string{"key1"})
	sample(4000)
	sample(10)
	reset()
	sample(30) // unmarked rollback
	tracker.RemoveStats("key1")
	reset()
	sample(70) // re-added before the pull
	pull()
	tracker.RemoveStats("key1")
	reset()
	sample(5) // re-added after everything was reported
	pull()

	if reported != moved {
		t.Fatalf("reported %d bytes, peer moved %d", reported, moved)
	}
}

func TestStatsTracker_AnyActiveSince(t *testing.T) {
	tracker := New()

	updateSample(tracker, "key1", "user@example.com", 100, 0, "1.2.3.4")

	if !tracker.AnyActiveSince([]string{"key1"}, time.Now().Add(-time.Hour)) {
		t.Fatal("expected key to be active for old cutoff")
	}

	if tracker.AnyActiveSince([]string{"key1"}, time.Now().Add(time.Hour)) {
		t.Fatal("did not expect key to be active for future cutoff")
	}
}

func TestStatsTracker_EndpointActivityReturnsNewestPerIP(t *testing.T) {
	tracker := New()

	updateSample(tracker, "key1", "user1@example.com", 100, 0, "1.1.1.1")
	updateSample(tracker, "key2", "user2@example.com", 100, 0, "1.1.1.1")
	updateSample(tracker, "key3", "user3@example.com", 100, 0, "2.2.2.2")

	now := time.Now()
	tracker.mu.Lock()
	tracker.stats["key1"].LastActiveTime = now.Add(-10 * time.Second)
	tracker.stats["key2"].LastActiveTime = now
	tracker.stats["key3"].LastActiveTime = now.Add(-5 * time.Second)
	tracker.mu.Unlock()

	activity := tracker.EndpointActivity([]string{"key1", "key2", "key3", "missing"})
	if len(activity) != 2 {
		t.Fatalf("expected 2 endpoint entries, got %d", len(activity))
	}

	if got := activity["1.1.1.1"]; got != now.Unix() {
		t.Fatalf("expected newest timestamp for 1.1.1.1, got %d", got)
	}
	if got := activity["2.2.2.2"]; got != now.Add(-5*time.Second).Unix() {
		t.Fatalf("unexpected timestamp for 2.2.2.2: %d", got)
	}
}

func TestStatsTracker_UpdateStatsBatch(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	tracker.UpdateStatsBatch([]Sample{
		{
			PublicKey:  "key1",
			Email:      "user1@example.com",
			Rx:         1000,
			Tx:         2000,
			EndpointIP: "1.1.1.1",
		},
		{
			PublicKey:  "key2",
			Email:      "user2@example.com",
			Rx:         3000,
			Tx:         4000,
			EndpointIP: "2.2.2.2",
		},
	})

	resp := tracker.GetUsersStats(ctx, false)
	if len(resp.Stats) != 4 {
		t.Fatalf("expected 4 stats, got %d", len(resp.Stats))
	}
}

func TestStatsTracker_UpdateStatsBatchDuplicateKeyLastWins(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	tracker.UpdateStatsBatch([]Sample{
		{
			PublicKey:  "key1",
			Email:      "user1@example.com",
			Rx:         100,
			Tx:         200,
			EndpointIP: "1.1.1.1",
		},
		{
			PublicKey:  "key1",
			Email:      "user1@example.com",
			Rx:         500,
			Tx:         600,
			EndpointIP: "3.3.3.3",
		},
	})

	resp := tracker.GetStats(ctx, []string{"key1"}, false)
	if len(resp.Stats) != 2 {
		t.Fatalf("expected 2 stats, got %d", len(resp.Stats))
	}

	entry := tracker.GetStatsEntries([]string{"key1"})["key1"]
	if entry == nil {
		t.Fatal("expected key1 entry")
	}
	if entry.CurrentRx != 500 || entry.CurrentTx != 600 {
		t.Fatalf("expected current counters 500/600, got %d/%d", entry.CurrentRx, entry.CurrentTx)
	}
	if entry.EndpointIP != "3.3.3.3" {
		t.Fatalf("expected endpoint 3.3.3.3, got %s", entry.EndpointIP)
	}
}

func TestStatsTracker_UpdateStatsBatchEmptyNoop(t *testing.T) {
	tracker := New()
	ctx := context.Background()

	tracker.UpdateStatsBatch(nil)
	tracker.UpdateStatsBatch([]Sample{})

	resp := tracker.GetUsersStats(ctx, false)
	if len(resp.Stats) != 0 {
		t.Fatalf("expected 0 stats after empty batch updates, got %d", len(resp.Stats))
	}
}

func TestTransfersRestoreNamedTrafficAndCoalesceHistory(t *testing.T) {
	tracker := New()
	ctx := t.Context()
	keys := []string{"key"}
	for i := int64(0); i < 100; i++ {
		updateSample(tracker, "key", "alice", i*3+1, 0, "")
		tracker.SetOwner("key", "bob")
		updateSample(tracker, "key", "bob", i*3+3, 0, "")
		tracker.SetOwner("key", "alice")
	}
	if got := tracker.GetUsersStats(ctx, false).Stats; len(got) != 2 {
		t.Errorf("got %d stats for two owners", len(got))
	}
	for _, reset := range []bool{false, true} {
		got := tracker.GetStats(ctx, keys, reset).Stats
		if len(got) != 1 || got[0].Name != "alice" || got[0].Value != 100 {
			t.Fatalf("alice pending = %v", got)
		}
	}
	got := tracker.GetUsersStats(ctx, true).Stats
	if len(got) != 1 || got[0].Name != "bob" || got[0].Value != 200 {
		t.Fatalf("remaining traffic = %v", got)
	}
	tracker.SetOwner("key", "bob")
	if len(tracker.GetStats(ctx, keys, false).Stats) != 0 {
		t.Fatal("reset traffic returned twice")
	}
}

func TestSetOwnerAfterDeletedEntryCleanup(t *testing.T) {
	for _, restore := range []bool{true, false} {
		st := New()
		updateSample(st, "key", "alice", 10, 0, "")
		st.SetOwner("key", "bob")
		st.RemoveStats("key")
		st.CleanupDeletedEntries()
		if restore {
			st.SetOwner("key", "alice")
			got := st.GetStats(t.Context(), []string{"key"}, false).Stats
			if len(got) != 1 || got[0].Name != "alice" || got[0].Value != 10 {
				t.Errorf("restored stats: %v", got)
			}
		}
		updateSample(st, "key", "alice", 5, 0, "")
		st.SetOwner("key", "carol")
		got := st.GetUsersStats(t.Context(), true).Stats
		if len(got) != 1 || got[0].Name != "alice" || got[0].Value != 15 {
			t.Fatalf("expected 15 bytes for alice, got %v", got)
		}
		if len(st.GetUsersStats(t.Context(), false).Stats) != 0 {
			t.Fatal("traffic counted twice")
		}
	}
}

func TestDelayedResetDistinctOwners(t *testing.T) {
	const owners = 50000
	st := New()
	for i := range owners {
		email := strconv.Itoa(i)
		st.SetOwner("k", email)
		updateSample(st, "k", email, int64(i+1), 0, "")
	}
	if len(st.retired) != owners-1 {
		t.Fatalf("pending balances: %d", len(st.retired))
	}
	st.RemoveStats("k")
	st.CleanupDeletedEntries()
	for _, reset := range []bool{false, true} {
		seen := make(map[string]bool, owners)
		for _, s := range st.GetUsersStats(t.Context(), reset).Stats {
			if s.Value != 1 || seen[s.Name] {
				t.Fatalf("incorrect balance: %v", s)
			}
			seen[s.Name] = true
		}
		if len(seen) != owners {
			t.Fatalf("reported %d balances", len(seen))
		}
	}
	if st.retired != nil || len(st.stats) != 0 {
		t.Fatal("reset retained reported balances")
	}
}

func TestConcurrentOwnerChangesAndCollection(t *testing.T) {
	st := New()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 10000 {
			email := []string{"alice", "bob"}[i%2]
			st.SetOwner("k", email)
			updateSample(st, "k", email, int64(i+1), 0, "")
		}
	}()
	totals := map[string]int64{}
	collect := func() {
		for _, s := range st.GetUsersStats(t.Context(), true).Stats {
			totals[s.Name] += s.Value
		}
	}
	for {
		select {
		case <-done:
			collect()
			if totals["alice"] != 5000 || totals["bob"] != 5000 {
				t.Fatalf("totals %v", totals)
			}
			return
		default:
			collect()
		}
	}
}

func TestOversizedResetKeepsRetiredAndCurrentBalances(t *testing.T) {
	st := New()
	updateSample(st, "key", "alice", 42, 0, "")
	st.SetOwner("key", "bob")
	updateSample(st, "key", "bob", 47, 0, "")
	updateSample(st, "gone", "carol", 0, 9, "")
	st.RemoveStats("gone")
	size := proto.Size(st.GetUsersStats(t.Context(), false))
	got := map[string]int64{}
	first, err := st.GetUsersStatsLimited(t.Context(), true, size-1)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Stats) == 0 || len(first.Stats) == 3 || proto.Size(first) > size-1 {
		t.Fatalf("partial reply has %d stats, %d bytes", len(first.Stats), proto.Size(first))
	}
	for _, stat := range first.Stats {
		got[stat.Name] += stat.Value
	}
	// The balances left out stay pending for the next poll.
	rest, err := st.GetUsersStatsLimited(t.Context(), true, size)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Stats)+len(rest.Stats) != 3 {
		t.Fatalf("stats across polls: %d + %d", len(first.Stats), len(rest.Stats))
	}
	for _, stat := range rest.Stats {
		got[stat.Name] += stat.Value
	}
	if got["alice"] != 42 || got["bob"] != 5 || got["carol"] != 9 {
		t.Fatalf("balances across polls: %v", got)
	}
	if len(st.GetUsersStats(t.Context(), false).Stats) != 0 {
		t.Fatal("duplicate traffic after reset")
	}
	if _, ok := st.stats["gone"]; ok {
		t.Fatal("reported deleted peer was kept")
	}
}

func TestUsersStatsResetKeepsBalanceThatCannotFit(t *testing.T) {
	st := New()
	huge := strings.Repeat("x", 64)
	updateSample(st, "huge", huge, 42, 0, "")
	updateSample(st, "key", "alice", 7, 0, "")
	only := New()
	updateSample(only, "key", "alice", 7, 0, "")
	limit := proto.Size(only.GetUsersStats(t.Context(), false))
	for range 2 {
		reply, err := st.GetUsersStatsLimited(t.Context(), true, limit)
		if err != nil {
			t.Fatal(err)
		}
		if proto.Size(reply) > limit {
			t.Fatalf("reply of %d bytes exceeds the limit", proto.Size(reply))
		}
	}
	// The reset never discards the balance no reply can carry: an
	// unlimited caller still collects it, and nothing else is repeated.
	got := st.GetUsersStats(t.Context(), true).Stats
	if len(got) != 1 || got[0].Name != huge || got[0].Value != 42 {
		t.Fatalf("pending after limited resets: %v", got)
	}
	if _, logged := st.oversized["huge"]; !logged {
		t.Fatal("oversized balance was not reported in the log")
	}
}

func TestUsersStatsResetDrainsOverGRPCLimit(t *testing.T) {
	const limit = 64 << 20
	st := New()
	// Reuse a long name across distinct keys so the encoded response crosses
	// the limit without allocating a 64 MiB wire buffer in the test.
	former := strings.Repeat("x", 1<<20)
	for i := range 64 {
		key := strconv.Itoa(i)
		updateSample(st, key, former, 1, 0, "")
		st.SetOwner(key, "current")
		updateSample(st, key, "current", 2, 0, "")
	}
	retired, current, polls := 0, 0, 0
	for {
		reply, err := st.GetUsersStatsLimited(t.Context(), true, limit)
		if err != nil {
			t.Fatal(err)
		}
		if len(reply.Stats) == 0 {
			break
		}
		if polls++; polls > 3 {
			t.Fatal("reset does not drain")
		}
		if size := proto.Size(reply); size > limit {
			t.Fatalf("reply of %d bytes exceeds the limit", size)
		}
		for _, s := range reply.Stats {
			if s.Value != 1 {
				t.Fatalf("unexpected delta: %d", s.Value)
			}
			if s.Name == former {
				retired++
			} else if s.Name == "current" {
				current++
			}
		}
	}
	if polls < 2 || retired != 64 || current != 64 {
		t.Fatalf("polls=%d retired=%d current=%d", polls, retired, current)
	}
}

// A balance a limited reset leaves pending is offered first on the next
// poll, so new former-owner balances arriving every poll cannot starve it.
func TestLimitedResetDeliversCarriedBalanceFirst(t *testing.T) {
	st := New()
	updateSample(st, "key", "alice", 7, 0, "")
	only := New()
	updateSample(only, "key", "alice", 7, 0, "")
	limit := proto.Size(only.GetUsersStats(t.Context(), false))
	delivered := false
	for i := range 4 {
		// A same-sized former-owner balance appears before every poll.
		key, name := fmt.Sprintf("r%02d", i), fmt.Sprintf("rxx%02d", i)
		updateSample(st, key, name, 7, 0, "")
		st.SetOwner(key, "other")
		reply, err := st.GetUsersStatsLimited(t.Context(), true, limit)
		if err != nil {
			t.Fatal(err)
		}
		if len(reply.Stats) != 1 || proto.Size(reply) > limit {
			t.Fatalf("poll %d: reply %v", i, reply.Stats)
		}
		delivered = delivered || reply.Stats[0].Name == "alice"
	}
	if !delivered {
		t.Fatal("active balance starved behind new former-owner balances")
	}
}

// Carried balances are offered longest waiting first, whatever their kind,
// so a backlog of former-owner balances cannot keep leapfrogging an active
// balance that has waited longer.
func TestLimitedResetDeliversOldestCarriedBalance(t *testing.T) {
	st := New()
	updateSample(st, "key", "alice", 7, 0, "")
	retire := func(i int) {
		key, name := fmt.Sprintf("r%02d", i), fmt.Sprintf("rxx%02d", i)
		updateSample(st, key, name, 7, 0, "")
		st.SetOwner(key, "other")
	}
	retire(0)
	retire(1)
	only := New()
	updateSample(only, "key", "alice", 7, 0, "")
	limit := proto.Size(only.GetUsersStats(t.Context(), false))
	delivered := -1
	for i := range 4 {
		if i > 0 {
			retire(i + 1)
		}
		reply, err := st.GetUsersStatsLimited(t.Context(), true, limit)
		if err != nil {
			t.Fatal(err)
		}
		if len(reply.Stats) != 1 || proto.Size(reply) > limit {
			t.Fatalf("poll %d: reply %v", i, reply.Stats)
		}
		if reply.Stats[0].Name == "alice" && delivered < 0 {
			delivered = i
		}
	}
	// Alice and one former-owner balance are both left out of the first
	// poll; at worst that balance goes first, and Alice goes next.
	if delivered < 0 || delivered > 2 {
		t.Fatalf("active balance delivered at poll %d", delivered)
	}
}

// A carried balance keeps its place in the queue when its key changes owner
// and the balance moves to the former owner's ledger.
func TestLimitedResetKeepsPriorityAcrossOwnerChange(t *testing.T) {
	st := New()
	updateSample(st, "key", "alice", 7, 0, "")
	retire := func(i int) {
		key, name := fmt.Sprintf("r%02d", i), fmt.Sprintf("rxx%02d", i)
		updateSample(st, key, name, 7, 0, "")
		st.SetOwner(key, "other")
	}
	retire(0)
	only := New()
	updateSample(only, "key", "alice", 7, 0, "")
	limit := proto.Size(only.GetUsersStats(t.Context(), false))
	first, err := st.GetUsersStatsLimited(t.Context(), true, limit)
	if err != nil || len(first.Stats) != 1 {
		t.Fatalf("first poll: %v %v", first, err)
	}
	if first.Stats[0].Name == "alice" {
		t.Skip("alice went first; nothing was carried")
	}
	// Alice is carried. Her key moves to bob, and newer balances arrive.
	st.SetOwner("key", "bob")
	for i := 1; i <= 5; i++ {
		retire(i)
	}
	next, err := st.GetUsersStatsLimited(t.Context(), true, limit)
	if err != nil || len(next.Stats) != 1 {
		t.Fatalf("second poll: %v %v", next, err)
	}
	if next.Stats[0].Name != "alice" {
		t.Fatalf("carried balance lost its place after the owner change: got %s", next.Stats[0].Name)
	}
}
