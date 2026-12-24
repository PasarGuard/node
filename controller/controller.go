package controller

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/backend/mtproto"
	"github.com/pasarguard/node/backend/wireguard"
	"github.com/pasarguard/node/backend/xray"
	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/config"
	"github.com/pasarguard/node/pkg/netutil"
	"github.com/pasarguard/node/pkg/sysstats"
)

const NodeVersion = "0.5.8"

// keepAliveGrace is added to the configured keep-alive so a panel whose
// health interval equals keep_alive does not trip the watchdog on jitter.
const keepAliveGrace = 5 * time.Second

// startTimeout bounds a core start, which does not follow the caller's
// cancellation: the panel gives up on Start after its RPC timeout (10 s by
// default) and then attaches to a core that came up meanwhile, while a large
// user list takes xray longer than that to load.
const startTimeout = 3 * time.Minute

// heartbeatHealthTimeout bounds the health check that tells a heartbeat Start
// from a repair Start. It runs under LockControl, so a hung core API must not
// hold the lock for long.
var heartbeatHealthTimeout = 3 * time.Second

type Service interface {
	Disconnect()
}

// Lock order: controlMu before mu. startMu is a leaf: it is never held while
// taking another lock or while a start runs.
type Controller struct {
	backend     backend.Backend
	activeData  *common.Backend // descriptor used to start the current backend
	cfg         *config.Config
	apiPort     int
	metricPort  int
	lastRequest time.Time
	stats       *common.SystemStatsResponse
	cancelFunc  context.CancelFunc
	mu          sync.RWMutex
	controlMu   sync.Mutex
	startMu     sync.Mutex         // guards startCancel; never held while starting
	startCancel context.CancelFunc // aborts the start in progress, if any
}

func New(cfg *config.Config) *Controller {
	_, cancel := context.WithCancel(context.Background())
	return &Controller{
		cfg:        cfg,
		apiPort:    netutil.FindFreePort(),
		metricPort: netutil.FindFreePort(),
		cancelFunc: cancel,
	}
}

func (c *Controller) ApiKey() uuid.UUID {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.ApiKey
}

func (c *Controller) Connect(keepAlive uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastRequest = time.Now()

	if c.cancelFunc != nil {
		c.cancelFunc()
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelFunc = cancel
	go c.recordSystemStats(ctx)
	if keepAlive > 0 {
		go c.keepAliveTracker(ctx, time.Duration(keepAlive)*time.Second)
	}
}

// Disconnect stops the backend. It first aborts a start in progress, which
// would otherwise hold mu until the core is up: process shutdown calls
// Disconnect without LockControl.
func (c *Controller) Disconnect() {
	c.abortStart()
	c.disconnect()
}

func (c *Controller) disconnect() {
	c.mu.Lock()
	if c.cancelFunc != nil {
		c.cancelFunc()
		c.cancelFunc = nil
	}
	backend := c.backend
	c.backend = nil
	c.activeData = nil
	c.mu.Unlock()

	// Shutdown backend outside of lock to avoid deadlock
	// Shutdown() will wait for process termination to complete
	if backend != nil {
		backend.Shutdown()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.apiPort = netutil.FindFreePort()
	c.metricPort = netutil.FindFreePort()
}

func (c *Controller) LockControl() {
	c.controlMu.Lock()
}

func (c *Controller) UnlockControl() {
	c.controlMu.Unlock()
}

func (c *Controller) NewRequest() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastRequest = time.Now()
}

func (c *Controller) LastRequest() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastRequest
}

// sameBackendConfig reports whether two Backend descriptors describe the same
// running configuration. Users are intentionally excluded — they are managed
// through their own sync RPCs, so a Start that only differs in the user list
// is still a heartbeat and must not cause a restart.
func sameBackendConfig(active, incoming *common.Backend) bool {
	if active == nil || incoming == nil {
		return false
	}
	if active.GetType() != incoming.GetType() {
		return false
	}
	if active.GetConfig() != incoming.GetConfig() {
		return false
	}
	// Compare exclude_inbounds as an ordered proto repeated field.
	tmp1 := &common.Backend{ExcludeInbounds: active.GetExcludeInbounds()}
	tmp2 := &common.Backend{ExcludeInbounds: incoming.GetExcludeInbounds()}
	return proto.Equal(tmp1, tmp2)
}

// StartOrAttach starts the core, or refreshes keep-alive if the same core is
// already running (heartbeat case). It only restarts when:
//   - No backend is running, or
//   - The running backend has stopped or fails its health check, or
//   - The incoming config differs from what started the current backend, and
//     the backend cannot apply the difference live.
//
// The start runs to the end even when the caller goes away, so a timed-out
// Start leaves a running core for the next Start or attach; Disconnect still
// aborts it.
//
// Caller must hold LockControl.
func (c *Controller) StartOrAttach(ctx context.Context, data *common.Backend) error {
	ctx, cancel := c.detachStart(ctx)
	defer cancel()

	back := c.Backend()
	if back != nil && back.Started() {
		c.mu.RLock()
		active := c.activeData
		c.mu.RUnlock()

		if sameBackendConfig(active, data) {
			err := backendHealthy(ctx, back)
			if err == nil {
				// Same config, backend healthy: this is a heartbeat. Just refresh.
				log.Println("StartOrAttach: backend already running with same config, refreshing keep-alive.")
				c.Connect(data.GetKeepAlive())
				syncStartUsers(ctx, back, data)
				return nil
			}
			// A backend can report started while it is broken (a WireGuard
			// interface that is gone), and the panel sends Start to repair it.
			log.Printf("StartOrAttach: running backend with same config is unhealthy, restarting: %v", err)
		} else if applyConfigLive(ctx, back, active, data) {
			log.Println("StartOrAttach: config changed, applied to the running backend without a restart.")
			c.mu.Lock()
			c.activeData = data
			c.mu.Unlock()
			c.Connect(data.GetKeepAlive())
			syncStartUsers(ctx, back, data)
			return nil
		} else {
			// Config changed while core is running: panel is sending a new config.
			log.Println("StartOrAttach: config changed, restarting backend.")
		}
	} else if back != nil {
		// Backend object exists but has stopped.
		log.Println("StartOrAttach: replacing a backend that is no longer running.")
	}

	if back != nil {
		c.disconnect()
	}
	if err := c.StartBackend(ctx, data); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("core not ready within %s: %w", startTimeout, err)
		}
		return err
	}
	c.Connect(data.GetKeepAlive())
	return nil
}

// syncStartUsers applies the users of a Start to a backend that kept running. They can differ from what it
// holds: updates get lost when the panel restarts, or while it cannot reach the node. The panel sends an
// empty list when it delivers the users separately, so that changes nothing. A failure is only logged,
// because the backend itself is fine and must not be restarted for it.
func syncStartUsers(ctx context.Context, back backend.Backend, data *common.Backend) {
	if len(data.GetUsers()) == 0 {
		return
	}
	sync := back.SyncUsers
	if live, ok := back.(backend.LiveUserSyncer); ok {
		sync = live.SyncUsersLive
	}
	if err := sync(ctx, data.GetUsers()); err != nil {
		log.Printf("StartOrAttach: could not apply all users to the running backend: %v", err)
	}
}

// backendHealthy reports why a running backend cannot serve, or nil. It does not
// follow the caller's cancellation, so an abandoned request does not restart a
// healthy core.
func backendHealthy(ctx context.Context, back backend.Backend) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), heartbeatHealthTimeout)
	defer cancel()
	_, err := back.GetSysStats(ctx)
	return err
}

// applyConfigLive asks a running backend to take a changed config without a
// restart. It reports false when the backend has to be restarted instead.
func applyConfigLive(ctx context.Context, back backend.Backend, active, incoming *common.Backend) bool {
	live, ok := back.(backend.LiveConfigApplier)
	if !ok || active == nil || active.GetType() != incoming.GetType() {
		return false
	}
	applied, err := live.ApplyConfigLive(ctx, incoming.GetConfig(), incoming.GetExcludeInbounds())
	if err != nil {
		log.Printf("StartOrAttach: live config update failed, restarting backend: %v", err)
		return false
	}
	return applied
}

// detachStart returns the context a start runs under: it keeps the request's
// values but not its cancellation, ends after startTimeout, and Disconnect
// cancels it.
func (c *Controller) detachStart(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), startTimeout)
	c.startMu.Lock()
	c.startCancel = cancel
	c.startMu.Unlock()

	return ctx, func() {
		c.startMu.Lock()
		c.startCancel = nil
		c.startMu.Unlock()
		cancel()
	}
}

// abortStart cancels the start in progress, if any. A start only runs under
// LockControl and clears startCancel before it returns, so callers that hold
// LockControl (Stop, the keep-alive tracker) always find nothing to abort.
func (c *Controller) abortStart() {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	if c.startCancel != nil {
		c.startCancel()
	}
}

// StartBackend starts the requested backend. The caller gets the error, and the node's own log the reason.
func (c *Controller) StartBackend(ctx context.Context, backend *common.Backend) error {
	err := c.startBackend(ctx, backend)
	if err != nil {
		logStartError(err)
	}
	return err
}

// logStartError logs the first line only: an error can carry the recent log lines of the core.
func logStartError(err error) {
	reason, _, _ := strings.Cut(err.Error(), "\n")
	log.Println("failed to start the backend:", reason)
}

func (c *Controller) startBackend(ctx context.Context, backend *common.Backend) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	switch backend.GetType() {
	case common.BackendType_XRAY:
		config, err := xray.NewConfig(backend.GetConfig(), backend.GetExcludeInbounds())
		if err != nil {
			return err
		}

		newBackend, err := xray.New(
			ctx,
			config,
			backend.GetUsers(),
			c.apiPort,
			c.metricPort,
			c.cfg,
		)
		if err != nil {
			return err
		}
		c.backend = newBackend

	case common.BackendType_WIREGUARD:
		config, err := wireguard.NewConfig(backend.GetConfig())
		if err != nil {
			return err
		}
		newBackend, err := wireguard.New(c.cfg, config, backend.GetUsers())
		if err != nil {
			return err
		}
		c.backend = newBackend
	case common.BackendType_MTPROTO:
		config, err := mtproto.NewConfig(backend.GetConfig())
		if err != nil {
			return err
		}
		newBackend, err := mtproto.New(ctx, c.cfg, config, backend.GetUsers())
		if err != nil {
			return err
		}
		c.backend = newBackend
	default:
		return errors.New("invalid backend type")
	}

	c.activeData = backend
	return nil
}

func (c *Controller) Backend() backend.Backend {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.backend
}

func keepAliveStale(lastRequest time.Time, keepAlive time.Duration) bool {
	now := time.Now()
	return now.Sub(lastRequest) >= keepAlive+keepAliveGrace
}

func (c *Controller) keepAliveTracker(ctx context.Context, keepAlive time.Duration) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.mu.RLock()
			stale := keepAliveStale(c.lastRequest, keepAlive)
			c.mu.RUnlock()
			if !stale {
				continue
			}

			// Serialize with Start/Stop so a late watchdog cannot kill a core
			// that StartBackend just created.
			c.LockControl()
			c.mu.RLock()
			stale = keepAliveStale(c.lastRequest, keepAlive)
			c.mu.RUnlock()
			if stale {
				log.Println("disconnect automatically due to keep alive timeout")
				c.Disconnect()
			}
			c.UnlockControl()
		}
	}
}

func (c *Controller) recordSystemStats(ctx context.Context) {
	interval := 1500 * time.Millisecond

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var sampler sysstats.Sampler
	collect := func() {
		stats, err := sampler.Sample(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("Failed to get system stats: %v", err)
			return
		}

		c.mu.Lock()
		c.stats = stats
		c.mu.Unlock()
	}

	collect()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			collect()
		}
	}
}

func (c *Controller) SystemStats(ctx context.Context) *common.SystemStatsResponse {
	c.mu.RLock()
	statsSnapshot := c.stats
	backendSnapshot := c.backend
	c.mu.RUnlock()

	response := &common.SystemStatsResponse{}
	if statsSnapshot != nil {
		response = &common.SystemStatsResponse{
			MemTotal:               statsSnapshot.GetMemTotal(),
			MemUsed:                statsSnapshot.GetMemUsed(),
			CpuCores:               statsSnapshot.GetCpuCores(),
			CpuUsage:               statsSnapshot.GetCpuUsage(),
			IncomingBandwidthSpeed: statsSnapshot.GetIncomingBandwidthSpeed(),
			OutgoingBandwidthSpeed: statsSnapshot.GetOutgoingBandwidthSpeed(),
			Uptime:                 statsSnapshot.GetUptime(),
		}
	}

	if backendSnapshot == nil {
		return response
	}

	// Backend uptime is owned by each backend implementation; controller only forwards it here.
	backendStats, err := backendSnapshot.GetSysStats(ctx)
	if err != nil {
		log.Printf("Failed to get backend uptime for system stats: %v", err)
		return response
	}

	response.Uptime = uint64(backendStats.GetUptime())
	return response
}

func (c *Controller) BaseInfoResponse() *common.BaseInfoResponse {
	c.mu.Lock()
	defer c.mu.Unlock()

	response := &common.BaseInfoResponse{
		Started:     false,
		CoreVersion: "",
		NodeVersion: NodeVersion,
	}

	if c.backend != nil {
		response.Started = c.backend.Started()
		response.CoreVersion = c.backend.Version()
	}

	return response
}

func (c *Controller) OutboundsLatency(ctx context.Context, request *common.LatencyRequest) (*common.LatencyResponse, error) {
	c.mu.RLock()
	backendSnapshot := c.backend
	c.mu.RUnlock()

	if backendSnapshot == nil {
		return &common.LatencyResponse{Latencies: []*common.Latency{}}, nil
	}

	return backendSnapshot.GetOutboundsLatency(ctx, request)
}
