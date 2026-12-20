package wireguard

import (
	"context"
	"fmt"
	"net"

	"github.com/pasarguard/node/common"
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

func (wg *WireGuard) syncUsersPartialReconcile(ctx context.Context, users []*common.User) error {
	return wg.reconcilePartial(ctx, users, func(keys map[wgtypes.Key]struct{}) {
		wg.samplePeersLocked(context.WithoutCancel(ctx), true, keys)
	})
}

// Copy only the keys, avoiding a clone of each peer's AllowedIPs.
func (ps *PeerStore) keysForUsers(users []*common.User) map[wgtypes.Key]struct{} {
	sampled := make(map[wgtypes.Key]struct{}, len(users))
	ps.mu.RLock()
	for _, pending := range users {
		key := ps.emailToKey[pending.GetEmail()]
		if peer := ps.peers[key]; peer != nil {
			sampled[peer.PublicKey] = struct{}{}
		}
	}
	ps.mu.RUnlock()
	return sampled
}

// SyncUserBatch preserves stream order and per-user validation. Share the
// first destructive update's counter read across the remaining users while
// syncMu keeps other syncs and periodic sampling out of the batch.
func (wg *WireGuard) SyncUserBatch(ctx context.Context, users []*common.User) error {
	wg.syncMu.Lock()
	defer wg.syncMu.Unlock()

	var sampled map[wgtypes.Key]struct{}
	for i := range users {
		err := wg.reconcilePartial(ctx, users[i:i+1], func(keys map[wgtypes.Key]struct{}) {
			if sampled == nil {
				sampled = wg.peerStore.keysForUsers(users[i:])
				wg.samplePeersLocked(context.WithoutCancel(ctx), true, sampled)
			}
			for key := range keys {
				if _, ok := sampled[key]; !ok {
					// A repeated email may revoke a key created in this batch.
					wg.samplePeersLocked(context.WithoutCancel(ctx), true, keys)
				}
				delete(sampled, key)
			}
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (wg *WireGuard) reconcilePartial(ctx context.Context, users []*common.User, beforeRemoval func(map[wgtypes.Key]struct{})) error {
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

	transferred := false
	for key, desired := range desiredPeers {
		currentOwner, exists := wg.peerStore.emailForKey(key)
		if !exists || currentOwner == desired.Email {
			continue
		}
		transferred = true
		if _, touched := touchedEmails[currentOwner]; !touched {
			return fmt.Errorf("wireguard public key %s is already assigned to user %s", key, currentOwner)
		}
	}

	diff, err := wg.buildSyncDiff(existingSubset, desiredPeers)
	if err != nil {
		return err
	}

	// Removing a peer destroys its counters. A transfer changes who
	// should receive the next delta even when the kernel config is unchanged.
	if len(diff.RemoveKeys) > 0 || transferred {
		only := make(map[wgtypes.Key]struct{}, len(diff.RemoveKeys))
		for key, peer := range existingSubset {
			if next := desiredPeers[key]; next == nil || next.Email != peer.Email {
				only[peer.PublicKey] = struct{}{}
			}
		}
		beforeRemoval(only)
	}
	// On cancellation retain revocations, same-key reductions and transfers.
	// Filter both sides of skipped grants so a rotation cannot become a deletion.
	var syncErr error
	if ctx.Err() != nil {
		if filterDeferredPeers(existingSubset, desiredPeers, touchedEmails) {
			syncErr = ctx.Err()
			diff, err = wg.buildSyncDiff(existingSubset, desiredPeers)
			if err != nil {
				return err
			}
		}
	}
	if len(diff.PeerConfigs) > 0 {
		wg.mu.RLock()
		if err := wg.ensureRunningWithManagerLocked(); err != nil {
			wg.mu.RUnlock()
			return err
		}
		manager := wg.manager
		wg.mu.RUnlock()

		if err := manager.ApplyPeers(diff.PeerConfigs); err != nil {
			return fmt.Errorf("failed to apply peer changes: %w", err)
		}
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

	return syncErr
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
