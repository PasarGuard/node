package wireguard

import (
	"context"
	"fmt"

	"github.com/pasarguard/node/common"
)

func (wg *WireGuard) syncUsersFull(ctx context.Context, users []*common.User) error {
	if err := ctx.Err(); err != nil {
		return err
	}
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
	wg.samplePeersLocked(ctx, true, nil)
	if err := ctx.Err(); err != nil {
		return err
	}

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
