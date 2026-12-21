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

// samplePeersLocked reads the peer counters into the tracker. The caller holds syncMu.
// Before a ReplacePeers it reads every peer that has completed a handshake, not only the
// recently active ones, because their counters are about to be destroyed.
// For targeted reads, true means every requested key was found and published.
// Idle peers without counters need no tracker entry.
func (wg *WireGuard) samplePeersLocked(ctx context.Context, beforeReset bool, only map[wgtypes.Key]struct{}) bool {
	if ctx.Err() != nil {
		return false
	}
	wg.mu.RLock()
	mgr := wg.manager
	cfg := wg.config
	wg.mu.RUnlock()

	if mgr == nil || cfg == nil {
		return false
	}

	device, err := mgr.GetDevice()
	if err != nil {
		wg.logStatsDeviceReadError(err)
		return false
	}

	if device == nil || len(device.Peers) == 0 {
		return false
	}
	activeHandshakeCutoff := time.Now().Add(-onlineActivityThreshold)

	// Size the batch by recent handshakes, even on mostly idle devices.
	active := len(only)
	if only == nil {
		for i := range device.Peers {
			if i&255 == 0 && ctx.Err() != nil {
				return false
			}
			last := device.Peers[i].LastHandshakeTime
			if !last.IsZero() && (beforeReset || !last.Before(activeHandshakeCutoff)) {
				active++
			}
		}
	}
	if active == 0 || ctx.Err() != nil {
		return false
	}
	idle := 0
	samples := make([]stats.Sample, 0, active)
	for i := range device.Peers {
		if i&255 == 0 && ctx.Err() != nil {
			return false
		}
		peer := &device.Peers[i]
		if peer.LastHandshakeTime.IsZero() {
			if only == nil {
				continue
			}
			if peer.ReceiveBytes == 0 && peer.TransmitBytes == 0 {
				if _, ok := only[peer.PublicKey]; ok {
					idle++
				}
				continue
			}
		}
		if !beforeReset && peer.LastHandshakeTime.Before(activeHandshakeCutoff) {
			continue
		}
		if only != nil {
			if _, ok := only[peer.PublicKey]; !ok {
				continue
			}
		}
		// Key.String allocates both an encoding buffer and its string.
		// Keep the fixed-size base64 buffer on the stack.
		var encoded [(wgtypes.KeyLen + 2) / 3 * 4]byte
		base64.StdEncoding.Encode(encoded[:], peer.PublicKey[:])
		peerKey := string(encoded[:])
		email, ok := wg.peerStore.emailForKey(peerKey)
		if !ok && only != nil {
			email, ok = wg.pendingCounters[peer.PublicKey]
		}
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

	// Publish the whole batch or none of it.
	if ctx.Err() != nil {
		return false
	}
	wg.statsTracker.UpdateStatsBatch(samples)
	return only == nil || len(samples)+idle == len(only)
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
