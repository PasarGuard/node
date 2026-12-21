package wireguard

import (
	"context"
	"encoding/base64"
	"log"
	"time"

	"github.com/pasarguard/node/pkg/stats"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const statsDeviceErrorLogInterval = time.Minute

// initStatsTickers initializes stats update tickers
func (wg *WireGuard) initStatsTickers(ctx context.Context) {
	wg.updateInterval = time.Duration(wg.cfg.StatsUpdateIntervalSeconds) * time.Second
	cleanupInterval := time.Duration(wg.cfg.StatsCleanupIntervalSeconds) * time.Second

	wg.updateTicker = time.NewTicker(wg.updateInterval)
	wg.cleanupTicker = time.NewTicker(cleanupInterval)

	go wg.runStatsUpdateLoop(ctx)
}

// runStatsUpdateLoop runs the stats update loop
func (wg *WireGuard) runStatsUpdateLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-wg.updateTicker.C:
			wg.updateConnectedPeers(ctx)
		case <-wg.cleanupTicker.C:
			wg.cleanupOfflineUsers(ctx)
		}
	}
}

// updateConnectedPeers updates stats for connected users only
func (wg *WireGuard) updateConnectedPeers(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	default:
	}

	// A sync that re-creates peers marks their counter reset in the tracker. Holding syncMu
	// from the device read to the tracker update keeps a sample read before such a reset
	// from being applied after the mark, which would count the old counter twice.
	wg.syncMu.Lock()
	defer wg.syncMu.Unlock()

	if err := wg.finishRevokedPeers(ctx); err != nil && ctx.Err() == nil {
		wg.emitWarningLogf("wireguard final peer accounting pending: %v", err)
	}
	wg.samplePeersLocked(ctx, false, nil)
}

func peerKeyString(key wgtypes.Key) string {
	// Key.String allocates both an encoding buffer and its string.
	// Keep the fixed-size base64 buffer on the stack.
	var encoded [(wgtypes.KeyLen + 2) / 3 * 4]byte
	base64.StdEncoding.Encode(encoded[:], key[:])
	return string(encoded[:])
}

// samplePeersLocked reads the peer counters into the tracker. The caller holds syncMu.
// Before a ReplacePeers it reads every peer that has completed a handshake, not only the
// recently active ones, because their counters are about to be destroyed.
// For targeted reads, true means every requested key is accounted for: published,
// idle without counters, or absent from two consecutive device dumps. Such a key's
// kernel counters are already gone, so later counts start from zero.
func (wg *WireGuard) samplePeersLocked(ctx context.Context, beforeReset bool, only map[wgtypes.Key]struct{}) bool {
	sampled, _ := wg.sampleMissingPeersLocked(ctx, beforeReset, only)
	return sampled
}

// sampleMissingPeersLocked is samplePeersLocked that also returns the requested
// keys confirmed absent from the device, which a transfer must reinstall.
func (wg *WireGuard) sampleMissingPeersLocked(ctx context.Context, beforeReset bool, only map[wgtypes.Key]struct{}) (bool, map[wgtypes.Key]struct{}) {
	if ctx.Err() != nil {
		return false, nil
	}
	wg.mu.RLock()
	mgr := wg.manager
	cfg := wg.config
	wg.mu.RUnlock()

	if mgr == nil || cfg == nil {
		return false, nil
	}

	device, err := mgr.GetDevice()
	if err != nil {
		wg.logStatsDeviceReadError(err)
		return false, nil
	}

	if device == nil || (only == nil && len(device.Peers) == 0) {
		return false, nil
	}
	activeHandshakeCutoff := time.Now().Add(-onlineActivityThreshold)

	// Size the batch by recent handshakes, even on mostly idle devices.
	active := len(only)
	if only == nil {
		for i := range device.Peers {
			if i&255 == 0 && ctx.Err() != nil {
				return false, nil
			}
			last := device.Peers[i].LastHandshakeTime
			if !last.IsZero() && (beforeReset || !last.Before(activeHandshakeCutoff)) {
				active++
			}
		}
	}
	if active == 0 || ctx.Err() != nil {
		return false, nil
	}
	idle := 0
	samples := make([]stats.Sample, 0, active)
	var present map[wgtypes.Key]struct{}
	if only != nil {
		present = make(map[wgtypes.Key]struct{}, len(only))
	}
	for i := range device.Peers {
		if i&255 == 0 && ctx.Err() != nil {
			return false, nil
		}
		peer := &device.Peers[i]
		if only != nil {
			if _, ok := only[peer.PublicKey]; !ok {
				continue
			}
			present[peer.PublicKey] = struct{}{}
		}
		if peer.LastHandshakeTime.IsZero() {
			if only == nil {
				continue
			}
			if peer.ReceiveBytes == 0 && peer.TransmitBytes == 0 {
				idle++
				continue
			}
		}
		if !beforeReset && peer.LastHandshakeTime.Before(activeHandshakeCutoff) {
			continue
		}
		peerKey := peerKeyString(peer.PublicKey)
		email, ok := wg.peerStore.emailForKey(peerKey)
		if !ok {
			continue
		}
		endpointIP := ""
		if peer.Endpoint != nil {
			endpointIP = peer.Endpoint.IP.String()
		}

		samples = append(samples, stats.Sample{
			PublicKey:  peerKey,
			Email:      email,
			Rx:         peer.ReceiveBytes,
			Tx:         peer.TransmitBytes,
			EndpointIP: endpointIP,
		})
	}

	var missing map[wgtypes.Key]struct{}
	for key := range only {
		if _, ok := present[key]; !ok {
			if missing == nil {
				missing = make(map[wgtypes.Key]struct{})
			}
			missing[key] = struct{}{}
		}
	}

	// Publish the whole batch or none of it.
	if ctx.Err() != nil {
		return false, nil
	}
	wg.statsTracker.UpdateStatsBatch(samples)
	if only == nil {
		return true, nil
	}
	if len(samples)+idle+len(missing) != len(only) {
		return false, nil
	}
	if len(missing) > 0 {
		// A dump can omit a live peer. Trust its absence only when a
		// second dump agrees, then count a re-added key from zero while
		// keeping its pending traffic.
		if !wg.confirmPeersAbsent(mgr, missing) || ctx.Err() != nil {
			return false, nil
		}
		absent := make([]string, 0, len(missing))
		for key := range missing {
			absent = append(absent, peerKeyString(key))
		}
		wg.statsTracker.MarkCounterReset(absent)
	}
	return true, missing
}

// confirmPeersAbsent reports whether a fresh device dump also lacks every key.
func (wg *WireGuard) confirmPeersAbsent(mgr *Manager, keys map[wgtypes.Key]struct{}) bool {
	device, err := mgr.GetDevice()
	if err != nil {
		wg.logStatsDeviceReadError(err)
		return false
	}
	if device == nil {
		return false
	}
	for i := range device.Peers {
		if _, ok := keys[device.Peers[i].PublicKey]; ok {
			return false
		}
	}
	return true
}

func (wg *WireGuard) logStatsDeviceReadError(err error) {
	now := time.Now()

	wg.mu.Lock()
	if !wg.lastStatsErrAt.IsZero() && now.Sub(wg.lastStatsErrAt) < statsDeviceErrorLogInterval {
		wg.mu.Unlock()
		return
	}
	wg.lastStatsErrAt = now
	wg.mu.Unlock()

	log.Printf("wireguard stats update skipped: failed to read device: %v", err)
	wg.emitWarningLogf("wireguard stats update skipped: failed to read device: %v", err)
}

// cleanupOfflineUsers removes deleted stats entries once their traffic has been reported.
func (wg *WireGuard) cleanupOfflineUsers(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	default:
		wg.statsTracker.CleanupDeletedEntries()
	}
}
