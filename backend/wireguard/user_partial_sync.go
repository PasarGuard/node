package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/pkg/stats"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// buildExistingPeersSubsetForTouched returns the subset of store peers whose email
// is in touchedEmails, keyed by public key — ready for use in buildSyncDiff.
// Uses O(1) per-email lookups via PeerStore instead of scanning all peers.
func (wg *WireGuard) buildExistingPeersSubsetForTouched(touchedEmails map[string]struct{}) map[string]*PeerInfo {
	result := make(map[string]*PeerInfo, len(touchedEmails))
	for email := range touchedEmails {
		if peer := wg.peerStore.GetByEmail(email); peer != nil {
			result[peer.PublicKey.String()] = peer
		}
	}
	return result
}

// SyncUserBatch keeps stream order. Only independent removals and rotations
// share a counter snapshot, and only when sent in the same ConfigureDevice.
// syncMu serializes user-space changes, but the kernel can still count bytes
// between GetDevice and ConfigureDevice. There is no atomic read-and-remove.
func (wg *WireGuard) SyncUserBatch(ctx context.Context, users []*common.User) error {
	wg.syncMu.Lock()
	defer wg.syncMu.Unlock()

	var firstErr error
	for len(users) > 0 {
		n, err := wg.applyDestructiveRun(ctx, users)
		if n == 0 {
			n = 1
			if users[0].GetEmail() == "" {
				err = backend.UserValidationError("email is required")
			} else {
				err = wg.syncUsersPartialReconcile(ctx, users[:1])
			}
		}
		if err != nil {
			if err != ctx.Err() && !backend.IsUserSyncError(err) {
				return err
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		users = users[n:]
	}
	return firstErr
}

// The pinned wgctrl internal/wglinux.buildBatches splits larger writes.
const maxPeerConfigs = 32

// Return zero to reconcile the next user individually. Stop at any dependency
// on an earlier change, including a key that is about to become available.
func (wg *WireGuard) applyDestructiveRun(ctx context.Context, users []*common.User) (int, error) {
	// Above either limit the pinned wgctrl internal/wglinux.buildBatches
	// issues separate netlink requests for each peer. Sample again instead.
	const maxIPs = 256
	if len(users) < 2 {
		return 0, nil
	}
	var diff SyncDiff
	keys := make(map[wgtypes.Key]struct{})
	added := make(map[wgtypes.Key]struct{})
	ips := 0
run:
	for _, user := range users {
		if len(diff.PeerConfigs) == maxPeerConfigs {
			break
		}
		oldKey, current, ok := wg.peerStore.keyForEmail(user.GetEmail())
		if !ok {
			break
		}
		if _, seen := keys[current]; seen {
			break
		}
		peer := user.GetProxies().GetWireguard()
		if peer.GetPublicKey() != "" && len(peer.GetPeerIps()) > 0 && shouldIncludeUserInInterface(user, wg.config.InterfaceName) {
			if peer.GetPublicKey() == oldKey || len(diff.PeerConfigs)+2 > maxPeerConfigs || ctx.Err() != nil {
				break
			}
			desired, err := wg.collectDesiredPeers([]*common.User{user})
			if err != nil || len(desired) != 1 {
				break
			}
			for key, next := range desired {
				if _, pending := wg.pendingCounters[next.ParsedKey]; pending {
					break run
				}
				if _, owned := wg.peerStore.emailForKey(key); owned {
					break run
				}
				ips += len(next.AllowedIPNets)
				if _, seen := added[next.ParsedKey]; seen || ips > maxIPs {
					break run
				}
				added[next.ParsedKey] = struct{}{}
				psk, _ := wg.config.GetPreSharedKey()
				diff.PeerConfigs = append(diff.PeerConfigs, buildAddConfig(next.ParsedKey, next.AllowedIPNets, psk))
				diff.UpsertPeers = append(diff.UpsertPeers, &PeerInfo{Email: next.Email, PublicKey: next.ParsedKey, AllowedIPs: next.AllowedIPNets})
			}
		}
		keys[current] = struct{}{}
		diff.RemoveKeys = append(diff.RemoveKeys, oldKey)
		diff.PeerConfigs = append(diff.PeerConfigs, buildRemoveConfig(current))
	}
	if len(keys) < 2 {
		return 0, nil
	}
	sampleCtx := ctx
	if len(diff.UpsertPeers) == 0 {
		sampleCtx = context.WithoutCancel(ctx)
	}
	if !wg.samplePeersLocked(sampleCtx, true, keys) || sampleCtx.Err() != nil {
		return 0, nil
	}
	// A failed write may still have applied any prefix of the batch, while
	// none of it is recorded. Retry each user individually: that path reads
	// the device again and records what already took effect, and a
	// persistent failure stops the stream at the user that caused it.
	if err := wg.applyPartialDiff(&diff); err != nil {
		return 0, nil
	}
	return len(keys), nil
}

func (wg *WireGuard) syncUsersPartialReconcile(ctx context.Context, users []*common.User) error {
	normalizedUsers := normalizeUsers(users)
	// Every user in the request is touched, including ones normalizeUsers drops (empty
	// peer_ips or no WireGuard credentials): the panel sends those when a user loses
	// WireGuard access, and their existing peer must be removed.
	touchedEmails := make(map[string]struct{}, len(users))
	for _, user := range users {
		if email := user.GetEmail(); email != "" {
			touchedEmails[email] = struct{}{}
		}
	}

	existingSubset := wg.buildExistingPeersSubsetForTouched(touchedEmails)

	desiredPeers, err := wg.collectDesiredPeers(normalizedUsers)
	if err != nil {
		return err
	}
	reductions := coveredReductions(existingSubset, desiredPeers)

	var syncErr error
	var blocked []string
	transferred := false
	for key, desired := range desiredPeers {
		if _, pending := wg.pendingCounters[desired.ParsedKey]; pending && ctx.Err() == nil {
			if syncErr == nil {
				syncErr = wg.finishRevokedPeers(ctx)
				if syncErr != nil && !backend.IsRetryLater(syncErr) {
					return syncErr
				}
			}
			if _, stillPending := wg.pendingCounters[desired.ParsedKey]; stillPending {
				blocked = append(blocked, key)
			}
		}
		currentOwner, exists := wg.peerStore.emailForKey(key)
		if !exists || currentOwner == desired.Email {
			continue
		}
		transferred = true
		if _, touched := touchedEmails[currentOwner]; !touched {
			return backend.UserValidationError(fmt.Sprintf("wireguard public key %s is already assigned to user %s", key, currentOwner))
		}
	}

	if len(blocked) > 0 {
		deferPeerChanges(existingSubset, desiredPeers, touchedEmails, blocked)
	}
	diff, err := wg.buildSyncDiff(existingSubset, desiredPeers)
	if err != nil {
		return err
	}

	// Removing a peer destroys its counters. A transfer changes who
	// should receive the next delta even when the kernel config is unchanged.
	sampled := true
	var missing map[wgtypes.Key]struct{}
	// An unverified key kept by this request is rewritten with a full config,
	// which re-creates it if the kernel lost it. Sample it first so a
	// confirmed absence restarts its counter from zero.
	var rewrite map[wgtypes.Key]struct{}
	for key, peer := range existingSubset {
		if _, unverified := wg.unverifiedPeers[peer.PublicKey]; unverified && desiredPeers[key] != nil {
			if rewrite == nil {
				rewrite = make(map[wgtypes.Key]struct{})
			}
			rewrite[peer.PublicKey] = struct{}{}
		}
	}
	if len(diff.RemoveKeys) > 0 || transferred || len(rewrite) > 0 {
		only := make(map[wgtypes.Key]struct{}, len(diff.RemoveKeys)+len(rewrite))
		for key, peer := range existingSubset {
			if next := desiredPeers[key]; next == nil || next.Email != peer.Email {
				only[peer.PublicKey] = struct{}{}
			}
		}
		for key := range rewrite {
			only[key] = struct{}{}
		}
		sampleCtx := context.WithoutCancel(ctx)
		sampled, missing = wg.sampleMissingPeersLocked(sampleCtx, true, only)
		if !sampled && transferred {
			sampled, missing = wg.sampleMissingPeersLocked(sampleCtx, true, only)
		}
	}
	// On cancellation retain revocations, same-key reductions and transfers.
	// Filter both sides of skipped grants so a rotation cannot become a deletion.
	if ctx.Err() != nil {
		if filterDeferredPeers(existingSubset, desiredPeers, touchedEmails) {
			syncErr = ctx.Err()
		}
	}
	if transferred && !sampled {
		// Keep the live peer and its counters until a retry can establish
		// the ownership boundary. A rotation by either owner must wait too.
		var pending []string
		for key, next := range desiredPeers {
			if current := existingSubset[key]; current != nil && current.Email != next.Email {
				delete(touchedEmails, current.Email)
				pending = append(pending, key)
			}
		}
		if len(pending) > 0 {
			for key, next := range desiredPeers {
				if _, apply := touchedEmails[next.Email]; !apply && existingSubset[key] == nil {
					pending = append(pending, key)
				}
			}
			deferPeerChanges(existingSubset, desiredPeers, touchedEmails, pending)
			syncErr = backend.RetryLater(fmt.Errorf("wireguard ownership transfer deferred: final counters unavailable"))
		}
	}
	if !sampled && transferred && ctx.Err() != nil {
		// Cancellation may have filtered an expanded grant, leaving only
		// its predecessor's revocation. Disable it without losing counters.
		if err := wg.disableUnsampledTransfers(existingSubset, desiredPeers, diff.TargetPeers); err != nil {
			return err
		}
	}
	if syncErr != nil {
		diff, err = wg.buildSyncDiff(existingSubset, desiredPeers)
		if err != nil {
			return err
		}
	}
	// Ownership can wait, but access cannot: a deferred change that only
	// narrows a key's networks is enforced now, still under its current
	// owner, whose counters it leaves untouched. A key the rebuilt diff still
	// removes, or one disabled above, is already restricted further.
	var narrowed []*PeerInfo
	for key, peer := range reductions {
		if desiredPeers[key] != nil || existingSubset[key] != nil {
			continue
		}
		if _, pending := wg.pendingCounters[peer.PublicKey]; !pending {
			narrowed = append(narrowed, peer)
		}
	}
	if err := wg.narrowDeferredPeers(narrowed); err != nil {
		return err
	}
	if err := wg.reinstallMissingPeers(diff, missing); err != nil {
		return err
	}
	unconfirmed := false
	if !sampled {
		// Without a sample, re-creating a lost key would lose its counter
		// reset. Update it only if present; it stays unverified for a retry.
		for i := range diff.PeerConfigs {
			if _, ok := rewrite[diff.PeerConfigs[i].PublicKey]; ok && !diff.PeerConfigs[i].Remove {
				diff.PeerConfigs[i].UpdateOnly = true
				unconfirmed = true
			}
		}
	}
	if err := wg.applyPartialDiff(diff); err != nil {
		return err
	}
	if unconfirmed && syncErr == nil {
		// The peer may still be missing: ask the panel to retry.
		return backend.RetryLater(errors.New("wireguard peer restoration unconfirmed: device unreadable"))
	}
	return syncErr
}

// coveredReductions lists, under their current owner, the requested changes
// that only drop some of an existing key's networks. A network that shrinks
// rather than disappears is left out: writing it could take an exact prefix
// from another peer whose own change is deferred.
func coveredReductions(existing map[string]*PeerInfo, desired map[string]*DesiredPeer) map[string]*PeerInfo {
	var out map[string]*PeerInfo
	for key, next := range desired {
		current := existing[key]
		if current == nil {
			continue
		}
		// Count distinct prefixes: a request may list one twice.
		want := len(prefixSet(next.AllowedIPNets))
		if want == 0 || want >= len(prefixSet(current.AllowedIPs)) || !heldExactly(current, next) {
			continue
		}
		if out == nil {
			out = make(map[string]*PeerInfo)
		}
		out[key] = &PeerInfo{Email: current.Email, PublicKey: current.PublicKey, AllowedIPs: next.AllowedIPNets}
	}
	return out
}

// narrowDeferredPeers replaces the allowed IPs of peers whose change is
// deferred and records them, so restoring the broader policy later is not
// mistaken for a no-op. UpdateOnly prevents resurrecting an absent peer.
func (wg *WireGuard) narrowDeferredPeers(peers []*PeerInfo) error {
	if len(peers) == 0 {
		return nil
	}
	configs := make([]wgtypes.PeerConfig, 0, len(peers))
	for _, peer := range peers {
		configs = append(configs, wgtypes.PeerConfig{
			PublicKey: peer.PublicKey, UpdateOnly: true, ReplaceAllowedIPs: true, AllowedIPs: peer.AllowedIPs,
		})
	}
	err := wg.applyPeerConfigs(configs)
	if err != nil {
		// wgctrl can split a write and fail after an earlier part applied.
		// Record what the device shows. A peer it cannot show is marked
		// unverified, so the next sync keeping it rewrites its config.
		peers = wg.observedNarrowings(peers)
	}
	if len(peers) > 0 {
		wg.ownershipMu.Lock()
		wg.peerStore.ApplyChanges(nil, peers)
		wg.ownershipMu.Unlock()
	}
	return err
}

// observedNarrowings returns the narrowed peers with the allowed IPs the
// device now shows, whether the write applied fully, partly or not at all.
// Peers the device cannot show keep their record and are marked unverified.
func (wg *WireGuard) observedNarrowings(peers []*PeerInfo) []*PeerInfo {
	wg.mu.RLock()
	manager := wg.manager
	wg.mu.RUnlock()
	var live map[wgtypes.Key][]net.IPNet
	if manager != nil {
		if device, err := manager.GetDevice(); err == nil && device != nil {
			live = make(map[wgtypes.Key][]net.IPNet, len(device.Peers))
			for i := range device.Peers {
				live[device.Peers[i].PublicKey] = device.Peers[i].AllowedIPs
			}
		}
	}
	var observed []*PeerInfo
	for _, peer := range peers {
		got, ok := live[peer.PublicKey]
		if !ok {
			if wg.unverifiedPeers == nil {
				wg.unverifiedPeers = make(map[wgtypes.Key]struct{})
			}
			wg.unverifiedPeers[peer.PublicKey] = struct{}{}
			continue
		}
		observed = append(observed, &PeerInfo{Email: peer.Email, PublicKey: peer.PublicKey, AllowedIPs: slices.Clone(got)})
	}
	return observed
}

func prefixSet(nets []net.IPNet) map[string]struct{} {
	set := make(map[string]struct{}, len(nets))
	for i := range nets {
		set[nets[i].String()] = struct{}{}
	}
	return set
}

// reinstallMissingPeers adds a full peer config for each upsert whose key the
// kernel no longer has. An ownership-only change otherwise sends no config,
// recording the new owner while the peer stays absent.
func (wg *WireGuard) reinstallMissingPeers(diff *SyncDiff, missing map[wgtypes.Key]struct{}) error {
	if len(missing) == 0 {
		return nil
	}
	configured := make(map[wgtypes.Key]struct{}, len(diff.PeerConfigs))
	for _, config := range diff.PeerConfigs {
		if !config.Remove {
			configured[config.PublicKey] = struct{}{}
		}
	}
	psk, _ := wg.config.GetPreSharedKey()
	for _, peer := range diff.UpsertPeers {
		if _, gone := missing[peer.PublicKey]; !gone {
			continue
		}
		if _, ok := configured[peer.PublicKey]; ok {
			continue
		}
		config, err := buildAddConfigFromPeerInfo(peer, psk)
		if err != nil {
			return err
		}
		config.ReplaceAllowedIPs = true
		diff.PeerConfigs = append(diff.PeerConfigs, config)
	}
	return nil
}

// Clear routing and replace the old credential with a random PSK that is
// never distributed. UpdateOnly prevents resurrecting an absent peer.
func (wg *WireGuard) disableUnsampledTransfers(existingSubset map[string]*PeerInfo, desiredPeers map[string]*DesiredPeer, targets map[string]*PeerInfo) error {
	var disable SyncDiff
	for key, peer := range existingSubset {
		if next := targets[key]; next != nil && next.Email != peer.Email && desiredPeers[key] == nil {
			psk, err := wgtypes.GenerateKey()
			if err != nil {
				return err
			}
			disable.PeerConfigs = append(disable.PeerConfigs, wgtypes.PeerConfig{
				PublicKey: peer.PublicKey, UpdateOnly: true, ReplaceAllowedIPs: true, PresharedKey: &psk,
			})
			disable.RemoveKeys = append(disable.RemoveKeys, key)
		}
	}
	if len(disable.RemoveKeys) > 0 {
		if err := wg.applyPeerConfigs(disable.PeerConfigs); err != nil {
			return err
		}
		if wg.pendingCounters == nil {
			wg.pendingCounters = make(map[wgtypes.Key]string)
		}
		wg.ownershipMu.Lock()
		wg.peerStore.ApplyChanges(disable.RemoveKeys, nil)
		for _, key := range disable.RemoveKeys {
			peer := existingSubset[key]
			wg.pendingCounters[peer.PublicKey] = peer.Email
			delete(existingSubset, key)
		}
		wg.ownershipMu.Unlock()
	}
	return nil
}

// These peers have no allowed IPs and a discarded PSK. Keep their counters
// under the original owner until the device can be read, before key reuse.
func (wg *WireGuard) finishRevokedPeers(ctx context.Context) error {
	if len(wg.pendingCounters) == 0 {
		return nil
	}
	if err := wg.refreshPendingCounters(ctx); err != nil {
		return err
	}
	chunk := make([]wgtypes.PeerConfig, 0, min(len(wg.pendingCounters), maxPeerConfigs))
	for key := range wg.pendingCounters {
		chunk = append(chunk, buildRemoveConfig(key))
		if len(chunk) == maxPeerConfigs {
			if err := wg.removePendingChunk(ctx, chunk); err != nil {
				return err
			}
			chunk = chunk[:0]
		}
	}
	if len(chunk) > 0 {
		return wg.removePendingChunk(ctx, chunk)
	}
	return nil
}

func (wg *WireGuard) removePendingChunk(ctx context.Context, chunk []wgtypes.PeerConfig) error {
	if err := ctx.Err(); err != nil {
		return backend.RetryLater(err)
	}
	if err := wg.applyPeerConfigs(chunk); err != nil {
		// A netlink error can follow any prefix of this write, including
		// the entire chunk. Only retire keys confirmed absent on readback.
		if readErr := wg.refreshPendingCounters(ctx); readErr != nil {
			return backend.RetryLater(errors.Join(err, readErr))
		}
		for _, peer := range chunk {
			if _, present := wg.pendingCounters[peer.PublicKey]; present {
				return backend.RetryLater(err)
			}
		}
		return nil
	}
	for _, peer := range chunk {
		wg.retirePendingPeer(peer.PublicKey)
	}
	return nil
}

func (wg *WireGuard) retirePendingPeer(key wgtypes.Key) {
	wg.statsTracker.RemoveStats(peerKeyString(key))
	delete(wg.pendingCounters, key)
	if len(wg.pendingCounters) == 0 {
		wg.pendingCounters = nil
	}
}

// Two agreeing device dumps also resolve removals whose acknowledgments
// were lost. A failed or canceled read must leave all pending keys intact.
func (wg *WireGuard) refreshPendingCounters(ctx context.Context) error {
	wg.mu.RLock()
	err := wg.ensureRunningWithManagerLocked()
	manager := wg.manager
	wg.mu.RUnlock()
	if err != nil {
		return err
	}
	device, err := manager.GetDevice()
	if err != nil {
		wg.logStatsDeviceReadError(err)
		return backend.RetryLater(fmt.Errorf("wireguard final counters unavailable: %w", err))
	}
	if device == nil {
		return backend.RetryLater(errors.New("wireguard device unavailable"))
	}
	present := make(map[wgtypes.Key]struct{}, len(wg.pendingCounters))
	samples := make([]stats.Sample, 0, len(wg.pendingCounters))
	collect := func(device *wgtypes.Device) {
		for i := range device.Peers {
			p := &device.Peers[i]
			if _, seen := present[p.PublicKey]; seen {
				continue
			}
			if email, ok := wg.pendingCounters[p.PublicKey]; ok {
				present[p.PublicKey] = struct{}{}
				samples = append(samples, stats.Sample{PublicKey: peerKeyString(p.PublicKey), Email: email, Rx: p.ReceiveBytes, Tx: p.TransmitBytes})
			}
		}
	}
	collect(device)
	// Counters already read are kept even when the call returns early.
	defer func() { wg.statsTracker.UpdateStatsBatch(samples) }()
	if len(present) < len(wg.pendingCounters) {
		// A dump can omit a live peer. Retire a key only when a second dump
		// agrees; one it shows stays pending and is removed next.
		if err := ctx.Err(); err != nil {
			return backend.RetryLater(err)
		}
		device, err = manager.GetDevice()
		if err != nil {
			wg.logStatsDeviceReadError(err)
			return backend.RetryLater(fmt.Errorf("wireguard pending peer absence unconfirmed: %w", err))
		}
		if device == nil {
			return backend.RetryLater(errors.New("wireguard device unavailable"))
		}
		collect(device)
	}
	if err := ctx.Err(); err != nil {
		return backend.RetryLater(err)
	}
	for key := range wg.pendingCounters {
		if _, ok := present[key]; !ok {
			wg.retirePendingPeer(key)
		}
	}
	return nil
}

func (wg *WireGuard) applyPeerConfigs(configs []wgtypes.PeerConfig) error {
	if len(configs) == 0 {
		return nil
	}
	wg.mu.RLock()
	if err := wg.ensureRunningWithManagerLocked(); err != nil {
		wg.mu.RUnlock()
		return err
	}
	manager := wg.manager
	wg.mu.RUnlock()

	if err := manager.ApplyPeers(configs); err != nil {
		return fmt.Errorf("failed to apply peer changes: %w", err)
	}
	return nil
}

func (wg *WireGuard) applyPartialDiff(diff *SyncDiff) error {
	if err := wg.applyPeerConfigs(diff.PeerConfigs); err != nil {
		return err
	}
	// Every unverified key this diff removed or fully rewrote now matches its
	// record. An update-only write may have hit a missing peer.
	for _, config := range diff.PeerConfigs {
		if config.Remove || (config.ReplaceAllowedIPs && !config.UpdateOnly) {
			delete(wg.unverifiedPeers, config.PublicKey)
		}
	}
	if len(wg.unverifiedPeers) == 0 {
		wg.unverifiedPeers = nil
	}
	wg.ownershipMu.Lock()
	defer wg.ownershipMu.Unlock()
	for _, peer := range diff.UpsertPeers {
		wg.statsTracker.SetOwner(peer.PublicKey.String(), peer.Email)
	}
	removedKeys := wg.peerStore.ApplyChanges(diff.RemoveKeys, diff.UpsertPeers)
	for _, key := range removedKeys {
		wg.statsTracker.RemoveStats(key)
	}

	return nil
}

// filterDeferredPeers leaves skipped peers untouched by the rebuilt diff.
func filterDeferredPeers(existing map[string]*PeerInfo, desired map[string]*DesiredPeer, touched map[string]struct{}) bool {
	var pending []string
	for key, next := range desired {
		if current := existing[key]; current == nil || !allowedIPsCovered(current, next) {
			pending = append(pending, key)
		}
	}
	if len(pending) == 0 {
		return false
	}

	deferPeerChanges(existing, desired, touched, pending)
	return true
}

// Keep both sides of deferred rotations and any peers depending on their prefixes.
func deferPeerChanges(existing map[string]*PeerInfo, desired map[string]*DesiredPeer, touched map[string]struct{}, pending []string) {
	oldKey := make(map[string]string, len(existing))
	for key, peer := range existing {
		oldKey[peer.Email] = key
	}
	incoming := make(map[string]string)
	claims := make(map[string]string)
	for key, next := range desired {
		if current := existing[key]; current != nil && current.Email != next.Email {
			incoming[next.Email] = key
		}
		for _, prefix := range next.AllowedIPNets {
			claims[prefix.String()] = key
		}
	}

	// A skipped owner keeps its old peer only if the key isn't reassigned.
	// Its prefixes then stay occupied, which can defer further updates.
	keep := func(key string) {
		current := existing[key]
		if current == nil || desired[key] != nil {
			return
		}
		if _, apply := touched[current.Email]; apply {
			return
		}
		delete(existing, key)
		for _, prefix := range current.AllowedIPs {
			if claimant := claims[prefix.String()]; desired[claimant] != nil {
				pending = append(pending, claimant)
			}
		}
	}
	for len(pending) > 0 {
		key := pending[0]
		pending = pending[1:]
		next := desired[key]
		if next == nil {
			continue
		}
		delete(desired, key)
		delete(touched, next.Email)
		if current := existing[key]; current != nil {
			if transfer := incoming[current.Email]; desired[transfer] != nil {
				pending = append(pending, transfer)
			}
		}
		// Either side of a transfer may have been deferred first.
		keep(key)
		keep(oldKey[next.Email])
	}
}

// heldExactly reports whether the key already holds every requested network
// as an exact prefix.
func heldExactly(current *PeerInfo, next *DesiredPeer) bool {
	have := prefixSet(current.AllowedIPs)
	for i := range next.AllowedIPNets {
		if _, ok := have[next.AllowedIPNets[i].String()]; !ok {
			return false
		}
	}
	return true
}

// Every requested network must fit inside a previously authorized network.
func allowedIPsCovered(current *PeerInfo, next *DesiredPeer) bool {
	for i := range next.AllowedIPNets {
		covered := false
		for j := range current.AllowedIPs {
			if peerIPAllowedOnInterface(&next.AllowedIPNets[i], []*net.IPNet{&current.AllowedIPs[j]}) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}
