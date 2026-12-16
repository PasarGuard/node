package wireguard

import (
	"context"
	"fmt"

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
		wg.samplePeersLocked(context.WithoutCancel(ctx), true, only)
	}
	// Finish explicit revocations even when the request expired in the
	// queue or during sampling. Never apply canceled grants or split a
	// key rotation by removing the old key without its replacement.
	var syncErr error
	if ctx.Err() != nil {
		for _, user := range normalizedUsers {
			if shouldIncludeUserInInterface(user, wg.config.InterfaceName) {
				delete(touchedEmails, user.GetEmail())
			}
		}
		for key, peer := range existingSubset {
			if _, revoked := touchedEmails[peer.Email]; !revoked {
				delete(existingSubset, key)
			}
		}
		if len(existingSubset) == 0 {
			return ctx.Err()
		}
		if len(diff.UpsertPeers) != 0 {
			syncErr = ctx.Err()
		}
		diff.RemoveKeys, diff.PeerConfigs = buildRemoveConfigsForPeers(existingSubset)
		diff.UpsertPeers = nil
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
