package wireguard

import (
	"context"
	"fmt"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/common"
)

func (wg *WireGuard) syncUsersFull(ctx context.Context, users []*common.User) error {
	normalizedUsers := normalizeUsers(users)
	existingByKey := wg.buildExistingPeersByKeySnapshot()

	desiredPeers, err := wg.collectDesiredPeers(normalizedUsers)
	if err != nil {
		return err
	}

	diff, err := wg.buildSyncDiff(existingByKey, desiredPeers)
	if err != nil {
		return err
	}

	if err := wg.finishRevokedPeers(context.WithoutCancel(ctx)); err != nil {
		if !backend.IsRetryLater(err) {
			return err
		}
		// Avoid ReplacePeers until the disabled peers are accounted for.
		// Still enforce removals and same-owner policy reductions in place.
		// Treat absent owners as explicit revocations. Deferring a new key
		// must also protect its owner's old key and any occupied prefixes.
		touched := make(map[string]struct{}, len(existingByKey))
		for _, old := range existingByKey {
			touched[old.Email] = struct{}{}
		}
		var blocked []string
		for key, next := range desiredPeers {
			old := existingByKey[key]
			if old == nil || old.Email != next.Email || !allowedIPsCovered(old, next) {
				blocked = append(blocked, key)
				if old != nil {
					delete(touched, old.Email)
				}
			}
		}
		if len(blocked) > 0 {
			deferPeerChanges(existingByKey, desiredPeers, touched, blocked)
		}
		safe, buildErr := wg.buildSyncDiff(existingByKey, desiredPeers)
		if buildErr != nil {
			return buildErr
		}
		if len(safe.RemoveKeys) > 0 {
			wg.samplePeersLocked(context.WithoutCancel(ctx), true, nil)
		}
		if applyErr := wg.applyPartialDiff(safe); applyErr != nil {
			return applyErr
		}
		return err
	}
	if !diff.Changed {
		return nil
	}

	psk, _ := wg.config.GetPreSharedKey()
	peerConfigs, appliedKeys := buildTargetPeerConfigs(diff.TargetPeers, psk)

	wg.mu.RLock()
	if err := wg.ensureRunningWithManagerLocked(); err != nil {
		wg.mu.RUnlock()
		return err
	}
	manager := wg.manager
	wg.mu.RUnlock()

	// ReplacePeers destroys every counter: count the traffic since the last stats tick first.
	// The complete snapshot is authoritative even if the caller disconnects.
	wg.samplePeersLocked(context.WithoutCancel(ctx), true, nil)

	if err := manager.ApplyPeersReplaceAll(peerConfigs); err != nil {
		return fmt.Errorf("failed to apply full peer snapshot: %w", err)
	}

	var validTargetPeers []*PeerInfo
	resetKeys := make([]string, 0, len(appliedKeys))
	for key, peer := range diff.TargetPeers {
		if _, ok := appliedKeys[key]; ok {
			validTargetPeers = append(validTargetPeers, peer)
			resetKeys = append(resetKeys, peer.PublicKey.String())
		}
	}

	wg.ownershipMu.Lock()
	defer wg.ownershipMu.Unlock()
	for _, peer := range diff.UpsertPeers {
		wg.statsTracker.SetOwner(peer.PublicKey.String(), peer.Email)
	}
	// ReplacePeers rewrote every peer, so no record can be stale.
	wg.unverifiedPeers = nil
	removedKeys := wg.peerStore.ReplaceAll(validTargetPeers)
	for _, key := range removedKeys {
		wg.statsTracker.RemoveStats(key)
	}
	// ReplacePeers re-created every applied peer, so their counters restarted at zero.
	wg.statsTracker.MarkCounterReset(resetKeys)

	return nil
}

func (wg *WireGuard) buildExistingPeersByKeySnapshot() map[string]*PeerInfo {
	existingPeers := wg.peerStore.GetAll()
	existingByKey := make(map[string]*PeerInfo, len(existingPeers))
	for _, peer := range existingPeers {
		existingByKey[peer.PublicKey.String()] = peer
	}

	return existingByKey
}
