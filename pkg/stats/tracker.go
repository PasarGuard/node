package stats

import (
	"cmp"
	"context"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/pasarguard/node/common"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// Entry tracks stats for one user (map key = public key)
type Entry struct {
	Email          string
	CurrentRx      int64
	CurrentTx      int64
	BaseRx         int64
	BaseTx         int64
	LastActiveTime time.Time
	EndpointIP     string
	IsDeleted      bool
}

// Sample is a single stats measurement for one WireGuard peer key.
type Sample struct {
	PublicKey  string
	Email      string
	Rx         int64
	Tx         int64
	EndpointIP string
}

type owner struct{ key, email string }
type delta struct{ rx, tx int64 }

// Tracker manages stats
type Tracker struct {
	stats   map[string]*Entry
	retired map[owner]delta // one outstanding balance per former owner and key
	// oversized holds keys already logged for a balance too large for any reply.
	oversized map[string]struct{}
	// Balances a reset left pending, with the reset that first left each one
	// out. The next reply offers them oldest first, before any new balance,
	// so a steady stream of new balances of either kind cannot starve them.
	carriedRetired map[owner]uint64
	carried        map[string]uint64
	resets         uint64

	mu sync.RWMutex
}

// New creates a new stats tracker
func New() *Tracker {
	return &Tracker{
		stats: make(map[string]*Entry),
	}
}

// UpdateStatsBatch applies many peer stats updates under a single lock.
func (st *Tracker) UpdateStatsBatch(samples []Sample) {
	if len(samples) == 0 {
		return
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	now := time.Now()
	for _, sample := range samples {
		st.applySampleLocked(sample, now)
	}
}

func (st *Tracker) applySampleLocked(sample Sample, activeAt time.Time) {
	entry, exists := st.stats[sample.PublicKey]
	if !exists {
		entry = &Entry{
			Email: sample.Email,
		}
		st.stats[sample.PublicKey] = entry
	}
	entry.Email = sample.Email
	entry.IsDeleted = false

	// Kernel counters only go down when the peer was re-created. The backend marks the
	// resets it causes itself; this catches any other one (it cannot see a new counter
	// that already passed the old value).
	if sample.Rx < entry.CurrentRx || sample.Tx < entry.CurrentTx {
		rebaseForCounterReset(entry)
	}

	// Skip update if values haven't changed
	if entry.CurrentRx == sample.Rx && entry.CurrentTx == sample.Tx {
		entry.EndpointIP = sample.EndpointIP
		return
	}

	// Any traffic growth implies peer is active.
	if sample.Rx > entry.CurrentRx || sample.Tx > entry.CurrentTx {
		entry.LastActiveTime = activeAt
	}

	entry.CurrentRx = sample.Rx
	entry.CurrentTx = sample.Tx

	// Update endpoint from periodic check.
	entry.EndpointIP = sample.EndpointIP
}

// GetStats returns stats for specific public keys (direct map lookup)
func (st *Tracker) GetStats(_ context.Context, keys []string, reset bool) *common.StatResponse {
	if reset {
		st.mu.Lock()
		defer st.mu.Unlock()
	} else {
		st.mu.RLock()
		defer st.mu.RUnlock()
	}

	response := &common.StatResponse{
		Stats: make([]*common.Stat, 0),
	}

	for _, key := range keys {
		entry, exists := st.stats[key]
		if !exists {
			continue
		}

		rx := entry.CurrentRx - entry.BaseRx
		tx := entry.CurrentTx - entry.BaseTx

		// Skip zero-delta entries
		response.Stats = appendDeltaStats(response.Stats, entry.Email, key, rx, tx)

		if reset {
			entry.BaseRx = entry.CurrentRx
			entry.BaseTx = entry.CurrentTx
			if entry.IsDeleted {
				delete(st.stats, key)
			}
		}
	}

	return response
}

// GetUsersStats returns stats for all public keys (all users)
func (st *Tracker) GetUsersStats(ctx context.Context, reset bool) *common.StatResponse {
	response, _ := st.GetUsersStatsLimited(ctx, reset, 0)
	return response
}

// ResponseLimitKey carries the transport's maximum encoded reply size in bytes.
type ResponseLimitKey struct{}

// statsField is the wire number of StatResponse.stats, used to size each element.
var statsField = (&common.StatResponse{}).ProtoReflect().Descriptor().Fields().ByName("stats").Number()

// GetUsersStatsLimited reports the pending balances that fit in limit encoded
// bytes. A reset commits only the balances in the reply, so the rest stay
// pending for the next poll instead of blocking every later reset. A balance
// too large for any reply stays pending too, so it is never lost, and is
// logged once.
// A zero limit leaves non-RPC callers unrestricted.
func (st *Tracker) GetUsersStatsLimited(ctx context.Context, reset bool, limit int) (*common.StatResponse, error) {
	if reset {
		st.mu.Lock()
		defer st.mu.Unlock()
	} else {
		st.mu.RLock()
		defer st.mu.RUnlock()
	}

	response := &common.StatResponse{
		Stats: make([]*common.Stat, 0, (len(st.stats)+len(st.retired))*2),
	}

	// fits keeps the stats appended after start if the reply stays within
	// limit. A balance's uplink and downlink are kept or dropped together.
	size := 0
	fits := func(start int, key string) bool {
		if limit <= 0 {
			return true
		}
		n := 0
		for _, stat := range response.Stats[start:] {
			n += protowire.SizeTag(statsField) + protowire.SizeBytes(proto.Size(stat))
		}
		if size+n <= limit {
			size += n
			return true
		}
		clear(response.Stats[start:])
		response.Stats = response.Stats[:start]
		if _, logged := st.oversized[key]; n > limit && reset && !logged {
			// Only a reset holds the write lock needed to record the warning.
			log.Printf("traffic balance of key %s stays pending: its %d bytes exceed the %d-byte reply limit", key, n, limit)
			if st.oversized == nil {
				st.oversized = make(map[string]struct{})
			}
			st.oversized[key] = struct{}{}
		}
		return false
	}
	// Balances left out of the reply. Allocated only once the limit is hit.
	var skippedRetired map[owner]struct{}
	var skipped map[string]struct{}
	addRetired := func(id owner, pending delta) {
		start := len(response.Stats)
		response.Stats = appendDeltaStats(response.Stats, id.email, id.key, pending.rx, pending.tx)
		if !fits(start, id.key) {
			if skippedRetired == nil {
				skippedRetired = make(map[owner]struct{})
			}
			skippedRetired[id] = struct{}{}
		}
	}
	addActive := func(key string, entry *Entry) {
		start := len(response.Stats)
		response.Stats = appendDeltaStats(response.Stats, entry.Email, key, entry.CurrentRx-entry.BaseRx, entry.CurrentTx-entry.BaseTx)
		if !fits(start, key) {
			if skipped == nil {
				skipped = make(map[string]struct{})
			}
			skipped[key] = struct{}{}
		}
	}
	// Balances left pending by earlier resets go first, longest waiting first.
	type waiting struct {
		since  uint64
		id     owner
		active bool
	}
	queue := make([]waiting, 0, len(st.carriedRetired)+len(st.carried))
	for id, since := range st.carriedRetired {
		if _, ok := st.retired[id]; ok {
			queue = append(queue, waiting{since: since, id: id})
		}
	}
	for key, since := range st.carried {
		if _, ok := st.stats[key]; ok {
			queue = append(queue, waiting{since: since, id: owner{key: key}, active: true})
		}
	}
	slices.SortFunc(queue, func(a, b waiting) int { return cmp.Compare(a.since, b.since) })
	for _, w := range queue {
		if w.active {
			addActive(w.id.key, st.stats[w.id.key])
		} else {
			addRetired(w.id, st.retired[w.id])
		}
	}
	for id, pending := range st.retired {
		if _, done := st.carriedRetired[id]; !done {
			addRetired(id, pending)
		}
	}
	for key, entry := range st.stats {
		if _, done := st.carried[key]; !done {
			addActive(key, entry)
		}
	}
	if reset {
		if limit > 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		for id := range st.retired {
			if _, keep := skippedRetired[id]; !keep {
				delete(st.retired, id)
			}
		}
		if len(st.retired) == 0 {
			st.retired = nil
		}
		st.resets++
		var carriedRetired map[owner]uint64
		for id := range skippedRetired {
			if carriedRetired == nil {
				carriedRetired = make(map[owner]uint64, len(skippedRetired))
			}
			since, ok := st.carriedRetired[id]
			if !ok {
				since = st.resets
			}
			carriedRetired[id] = since
		}
		var carried map[string]uint64
		for key := range skipped {
			if carried == nil {
				carried = make(map[string]uint64, len(skipped))
			}
			since, ok := st.carried[key]
			if !ok {
				since = st.resets
			}
			carried[key] = since
		}
		st.carriedRetired, st.carried = carriedRetired, carried
		for key, entry := range st.stats {
			if _, keep := skipped[key]; keep {
				continue
			}
			entry.BaseRx = entry.CurrentRx
			entry.BaseTx = entry.CurrentTx
			if entry.IsDeleted {
				delete(st.stats, key)
			}
		}
	}
	return response, nil
}

// GetStatsEntries returns stats entries for specific public keys
func (st *Tracker) GetStatsEntries(keys []string) map[string]*Entry {
	st.mu.RLock()
	defer st.mu.RUnlock()

	result := make(map[string]*Entry)
	for _, key := range keys {
		if entry, exists := st.stats[key]; exists {
			// Return copy to prevent external modification
			result[key] = &Entry{
				Email:          entry.Email,
				CurrentRx:      entry.CurrentRx,
				CurrentTx:      entry.CurrentTx,
				BaseRx:         entry.BaseRx,
				BaseTx:         entry.BaseTx,
				LastActiveTime: entry.LastActiveTime,
				EndpointIP:     entry.EndpointIP,
				IsDeleted:      entry.IsDeleted,
			}
		}
	}

	return result
}

// AnyActiveSince reports whether any key has activity after the provided cutoff.
func (st *Tracker) AnyActiveSince(keys []string, cutoff time.Time) bool {
	st.mu.RLock()
	defer st.mu.RUnlock()

	for _, key := range keys {
		entry, exists := st.stats[key]
		if !exists {
			continue
		}
		if entry.LastActiveTime.After(cutoff) {
			return true
		}
	}

	return false
}

// EndpointActivity returns endpoint IP -> last seen unix timestamp for provided keys.
// If multiple keys share endpoint IP, the newest timestamp wins.
func (st *Tracker) EndpointActivity(keys []string) map[string]int64 {
	st.mu.RLock()
	defer st.mu.RUnlock()

	var result map[string]int64
	for _, key := range keys {
		entry, exists := st.stats[key]
		if !exists || entry.EndpointIP == "" || entry.LastActiveTime.IsZero() {
			continue
		}

		ts := entry.LastActiveTime.Unix()
		if result == nil {
			result = make(map[string]int64)
		}

		if prev, ok := result[entry.EndpointIP]; !ok || ts > prev {
			result[entry.EndpointIP] = ts
		}
	}

	return result
}

// rebaseForCounterReset keeps the unreported delta across a kernel counter reset: the
// counter restarts at zero and the baseline becomes -pending, so the next sample is
// reported in full on top of what was still pending. Calling it again before a new
// sample changes nothing.
func rebaseForCounterReset(entry *Entry) {
	entry.BaseRx = -max(entry.CurrentRx-entry.BaseRx, 0)
	entry.BaseTx = -max(entry.CurrentTx-entry.BaseTx, 0)
	entry.CurrentRx = 0
	entry.CurrentTx = 0
}

// MarkCounterReset records that the kernel re-created these peers, so their counters
// restarted at zero. Pending traffic is kept and the next sample counts in full, even
// when it is already above the old counter. Only mark peers that really were re-created,
// and never apply a sample read before the reset after this call: either would report
// the old counter a second time.
func (st *Tracker) MarkCounterReset(keys []string) {
	st.mu.Lock()
	defer st.mu.Unlock()

	for _, key := range keys {
		if entry, exists := st.stats[key]; exists {
			rebaseForCounterReset(entry)
		}
	}
}

// SetOwner isolates pending traffic when a key is transferred or reused.
// A transfer without a kernel reset keeps the current counters as the baseline.
func (st *Tracker) SetOwner(key, email string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := st.stats[key]
	if e == nil {
		// Cleanup can drop the active entry while a former owner still
		// has traffic waiting. Keep ordinary new peers lazily allocated.
		if _, ok := st.retired[owner{key, email}]; !ok {
			return
		}
		e = &Entry{}
		st.stats[key] = e
	} else if e.Email == email {
		return
	}
	rx, tx := e.CurrentRx-e.BaseRx, e.CurrentTx-e.BaseTx
	if rx > 0 || tx > 0 {
		if st.retired == nil {
			st.retired = make(map[owner]delta)
		}
		id := owner{key, e.Email}
		pending := st.retired[id]
		st.retired[id] = delta{pending.rx + rx, pending.tx + tx}
		// The balance keeps its place in the queue of pending replies.
		if since, ok := st.carried[key]; ok {
			if earlier, ok := st.carriedRetired[id]; !ok || since < earlier {
				if st.carriedRetired == nil {
					st.carriedRetired = make(map[owner]uint64)
				}
				st.carriedRetired[id] = since
			}
		}
	}
	delete(st.carried, key)
	// A returning owner's balance becomes part of the ordinary named delta.
	id := owner{key, email}
	pending := st.retired[id]
	delete(st.retired, id)
	if len(st.retired) == 0 {
		st.retired = nil
	}
	if since, ok := st.carriedRetired[id]; ok {
		delete(st.carriedRetired, id)
		if st.carried == nil {
			st.carried = make(map[string]uint64)
		}
		st.carried[key] = since
	}
	*e = Entry{Email: email, CurrentRx: e.CurrentRx, CurrentTx: e.CurrentTx,
		BaseRx: e.CurrentRx - pending.rx, BaseTx: e.CurrentTx - pending.tx}
}

// RemoveStats marks a peer as deleted but keeps counters until a reset reports them.
func (st *Tracker) RemoveStats(publicKey string) {
	st.mu.Lock()
	defer st.mu.Unlock()

	entry, exists := st.stats[publicKey]
	if !exists {
		return
	}

	// The kernel peer is gone with its counters: a re-add of this key starts a new
	// counter at zero, while the pending delta stays reportable.
	rebaseForCounterReset(entry)

	// Mark deleted and clear active time so online checks return offline immediately.
	entry.IsDeleted = true
	entry.LastActiveTime = time.Time{}
}

// ClearAllStats clears all stats
func (st *Tracker) ClearAllStats() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.stats = make(map[string]*Entry)
	st.retired = nil
	st.oversized = nil
	st.carriedRetired, st.carried = nil, nil
}

// CleanupDeletedEntries removes deleted peers once their remaining delta is fully accounted.
func (st *Tracker) CleanupDeletedEntries() {
	st.mu.Lock()
	defer st.mu.Unlock()

	for key, entry := range st.stats {
		if entry.IsDeleted && entry.CurrentRx == entry.BaseRx && entry.CurrentTx == entry.BaseTx {
			delete(st.stats, key)
		}
	}
}
