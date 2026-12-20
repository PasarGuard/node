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
	// On cancellation retain revocations, same-key reductions and transfers.
	// Filter both sides of skipped grants so a rotation cannot become a deletion.
	var syncErr error
	if ctx.Err() != nil {
		var incoming map[string]string
		if transferred {
			incoming = make(map[string]string)
			for key, next := range desiredPeers {
				if current := existingSubset[key]; current != nil && current.Email != next.Email {
					incoming[next.Email] = key
				}
			}
		}
		for key, next := range desiredPeers {
			if current := existingSubset[key]; current != nil && allowedIPsCovered(current, next) {
				continue
			}
			syncErr = ctx.Err()
			// Defer dependent transfers together. Keep the existing keys
			// until the email filter below distinguishes owners with skipped
			// assignments from those explicitly losing access.
			for desiredPeers[key] != nil {
				delete(touchedEmails, desiredPeers[key].Email)
				delete(desiredPeers, key)
				current := existingSubset[key]
				if current == nil {
					break
				}
				key = incoming[current.Email]
			}
		}
		if syncErr != nil {
			for key, current := range existingSubset {
				if _, apply := touchedEmails[current.Email]; !apply && desiredPeers[key] == nil {
					delete(existingSubset, key)
				}
			}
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
