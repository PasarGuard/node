package xray

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/backend/xray/api"
	"github.com/pasarguard/node/common"
)

// Keep validation errors per protocol so a malformed credential cannot
// revoke a live account or prevent unrelated inbounds from syncing.
func setupUserAccount(user *common.User) (settings api.ProxySettings, invalid map[string]error) {
	for _, protocol := range []string{Vmess, Vless, Trojan, Shadowsocks, Hysteria, Masque, Wireguard} {
		if err := prepareAccount(user, protocol, &settings); err != nil {
			if invalid == nil {
				invalid = make(map[string]error)
			}
			invalid[protocol] = err
		}
	}
	return settings, invalid
}

// Accounts are immutable after construction. Share them across a user's
// inbounds, applying per-inbound adjustments on copies in inboundAccount.
func prepareAccount(user *common.User, protocol string, settings *api.ProxySettings) error {
	proxies := user.GetProxies()
	var err error
	switch protocol {
	case Vmess:
		if settings.Vmess == nil && proxies.GetVmess() != nil {
			settings.Vmess, err = api.NewVmessAccount(user)
		}
	case Vless:
		if settings.Vless == nil && proxies.GetVless() != nil {
			settings.Vless, err = api.NewVlessAccount(user)
		}
	case Trojan:
		if settings.Trojan == nil && proxies.GetTrojan() != nil {
			settings.Trojan = api.NewTrojanAccount(user)
		}
	case Shadowsocks:
		if settings.Shadowsocks == nil && proxies.GetShadowsocks() != nil {
			settings.Shadowsocks = api.NewShadowsocksTcpAccount(user)
			settings.Shadowsocks2022 = api.NewShadowsocksAccount(user)
		}
	case Hysteria:
		if settings.Hysteria == nil && proxies.GetHysteria() != nil {
			settings.Hysteria = api.NewHysteriaAccount(user)
		}
	case Masque:
		if settings.Masque == nil && proxies.GetMasque() != nil {
			settings.Masque = api.NewMasqueAccount(user)
		}
	case Wireguard:
		// The panel sends an empty message for users without WireGuard keys.
		if settings.Wireguard == nil && proxies.GetWireguard().GetPublicKey() != "" {
			settings.Wireguard, err = api.NewWireguardAccount(user)
		}
	}
	return err
}

func inboundFlow(inbound *Inbound) string {
	if inbound == nil || inbound.Settings == nil {
		return ""
	}
	flow, _ := inbound.Settings["flow"].(string)
	return flow
}

func accountForAPI(inbound *Inbound, account api.Account) api.Account {
	vlessAccount, ok := account.(*api.VlessAccount)
	if !ok {
		return account
	}

	overrideFlow := inboundFlow(inbound)
	if overrideFlow == "" {
		return account
	}

	copy := *vlessAccount
	copy.Flow = overrideFlow
	return &copy
}

func wireguardInboundNetwork(address string) *net.IPNet {
	address = strings.TrimSpace(address)
	if _, network, err := net.ParseCIDR(address); err == nil {
		return network
	}
	ip := net.ParseIP(address)
	if ip == nil {
		return nil
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		return &net.IPNet{IP: ipv4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
}

func (i *Inbound) wireguardAccountForInbound(account *api.WireguardAccount) (*api.WireguardAccount, bool) {
	addresses, hasAddress := i.Settings["address"]
	var interfaceNets []*net.IPNet
	switch values := addresses.(type) {
	case []any:
		for _, address := range values {
			if value, ok := address.(string); ok {
				if network := wireguardInboundNetwork(value); network != nil {
					interfaceNets = append(interfaceNets, network)
				}
			}
		}
	case []string:
		for _, address := range values {
			if network := wireguardInboundNetwork(address); network != nil {
				interfaceNets = append(interfaceNets, network)
			}
		}
	}

	allowed := make([]string, 0, len(account.AllowedIPs))
	for _, cidr := range account.AllowedIPs {
		_, peerNet, err := net.ParseCIDR(cidr)
		if err != nil {
			log.Printf("skipping wireguard user %s with invalid peer IP %s: %v", account.GetEmail(), cidr, err)
			return nil, false
		}
		if !hasAddress {
			allowed = append(allowed, cidr)
			continue
		}
		for _, pool := range interfaceNets {
			peerBits, _ := peerNet.Mask.Size()
			poolBits, _ := pool.Mask.Size()
			if len(peerNet.IP) == len(pool.IP) && pool.Contains(peerNet.IP) && peerBits >= poolBits {
				allowed = append(allowed, cidr)
				break
			}
		}
	}
	if len(allowed) == 0 {
		return nil, false
	}
	filtered := *account
	filtered.AllowedIPs = allowed
	return &filtered, true
}

const defaultClassicShadowsocksMethod = "chacha20-ietf-poly1305"

func classicShadowsocksAccount(inbound *Inbound, account *api.ShadowsocksTcpAccount) *api.ShadowsocksTcpAccount {
	copy := *account
	method, _ := inbound.Settings["method"].(string)
	if method == "" {
		method = defaultClassicShadowsocksMethod
	}
	copy.Method = strings.ToLower(method)
	return &copy
}

func checkShadowsocks2022(method string, account api.ShadowsocksAccount) api.ShadowsocksAccount {
	account.Password = common.EnsureBase64Password(account.Password, method)

	return account
}

func isActiveInbound(inbound *Inbound, inbounds []string, settings api.ProxySettings) (api.Account, bool) {
	if !slices.Contains(inbounds, inbound.Tag) {
		return nil, false
	}
	return inboundAccount(inbound, settings)
}

func inboundAccount(inbound *Inbound, settings api.ProxySettings) (api.Account, bool) {
	switch inbound.Protocol {
	case Vless:
		if settings.Vless == nil {
			return nil, false
		}
		return settings.Vless, true

	case Vmess:
		if settings.Vmess == nil {
			return nil, false
		}
		return settings.Vmess, true

	case Trojan:
		if settings.Trojan == nil {
			return nil, false
		}
		return settings.Trojan, true

	case Shadowsocks:
		method, ok := inbound.Settings["method"].(string)
		if ok && strings.HasPrefix(method, "2022-blake3") {
			if settings.Shadowsocks2022 == nil {
				return nil, false
			}
			account := checkShadowsocks2022(method, *settings.Shadowsocks2022)

			return &account, true
		}
		if settings.Shadowsocks == nil {
			return nil, false
		}
		return classicShadowsocksAccount(inbound, settings.Shadowsocks), true

	case Hysteria:
		if settings.Hysteria == nil {
			return nil, false
		}
		return settings.Hysteria, true

	case Masque:
		if settings.Masque == nil {
			return nil, false
		}
		return settings.Masque, true

	case Wireguard:
		if settings.Wireguard == nil {
			return nil, false
		}
		account, ok := inbound.wireguardAccountForInbound(settings.Wireguard)
		if !ok {
			return nil, false
		}
		return account, true
	}
	return nil, false
}

func wireguardPeerReplaced(current, next *api.WireguardAccount) bool {
	return current.PublicKey != next.PublicKey || (current.PreSharedKey != "" && next.PreSharedKey == "")
}

// Xray returns ordinary application rejections as codes.Unknown.
func rpcOutcomeUncertain(err error) bool {
	switch status.Code(err) {
	case codes.Canceled, codes.DeadlineExceeded, codes.Unavailable:
		return true
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// xrayUnreachable reports a failure that concerns the core rather than one user.
// The request may still have been applied, so it stays uncertain as well.
func xrayUnreachable(err error) bool {
	return status.Code(err) == codes.Unavailable
}

// removalError keeps a failed revocation specific to its user, unless the
// core was unreachable, which every later user in the stream would hit too.
func removalError(failure error, causes ...error) error {
	for _, cause := range causes {
		if xrayUnreachable(cause) {
			return backend.RetryLater(failure)
		}
	}
	return backend.UserRemovalError(failure.Error())
}

// removalFoundNoUser reports Xray's definite answer that email is not on the
// inbound ("User x not found." from VLESS, VMess, Trojan and Shadowsocks,
// "user x not found" from Masque), which needs no confirming lookup.
func removalFoundNoUser(err error, email string) bool {
	if status.Code(err) != codes.Unknown {
		return false
	}
	return strings.Contains(strings.ToLower(status.Convert(err).Message()), strings.ToLower("user "+email+" not found"))
}

// applyUser commits a live change only after Xray accepts it. The caller
// holds syncMu, so the immutable previous account remains valid across RPCs.
func (x *Xray) applyUser(ctx context.Context, inbound *Inbound, email string, next api.Account) error {
	inbound.mu.RLock()
	cached, known := inbound.clients[email]
	previous, _ := committedAccount(cached).(*api.WireguardAccount)
	inbound.mu.RUnlock()

	remove := true
	if peer, ok := next.(*api.WireguardAccount); ok {
		remove = known && (previous == nil || wireguardPeerReplaced(previous, peer))
	}
	var lostRemoval, removeErr error
	if remove {
		err := x.handler.RemoveInboundUser(ctx, inbound.Tag, email)
		if err != nil && (next == nil || known) {
			failure := fmt.Errorf("remove user %s from inbound %s: %w", email, inbound.Tag, err)
			if inbound.Protocol == Wireguard {
				if rpcOutcomeUncertain(err) {
					inbound.excludeRevokedUser(email)
				}
				return removalError(failure, err)
			}
			absent, confirmed := removalFoundNoUser(err, email), true
			if !absent {
				absent, confirmed = x.handler.InboundUserAbsent(ctx, inbound.Tag, email)
			}
			if !absent {
				if next == nil || confirmed || !rpcOutcomeUncertain(err) {
					if !confirmed && rpcOutcomeUncertain(err) {
						// A lost revocation must not survive a restart or
						// suppress a later request to restore this account.
						inbound.excludeRevokedUser(email)
					}
					return removalError(failure, err)
				}
				// A lost reply and failed lookup can leave the slot empty.
				// Let Xray decide whether the replacement can be added.
				lostRemoval, removeErr = failure, err
			}
		}
	}
	if next == nil {
		inbound.removeUser(email)
		return nil
	}
	if err := x.handler.AddInboundUser(ctx, inbound.Tag, accountForAPI(inbound, next)); err != nil {
		// A successful removal is committed even if the replacement
		// fails. Never reauthorize a revoked key. In-place WireGuard
		// updates with lost replies need a safe restart policy and a retry.
		if inbound.Protocol == Wireguard && (remove || previous == nil) && rpcOutcomeUncertain(err) {
			// A new key may already be live. Keep a removal marker even
			// when there was no previous account to exclude from restart.
			inbound.excludeRevokedUser(email)
		} else if remove {
			inbound.removeUser(email)
		} else if peer, ok := next.(*api.WireguardAccount); ok && previous != nil && rpcOutcomeUncertain(err) {
			inbound.markUncertain(peer)
		}
		if lostRemoval != nil {
			return removalError(errors.Join(lostRemoval, err), removeErr, err)
		}
		if xrayUnreachable(err) {
			return backend.RetryLater(err)
		}
		return err
	}
	inbound.updateUser(next)
	return nil
}

// A canceled request may narrow a peer's policy, but cannot grant a new
// address or change credentials. Compare networks, including subnet changes.
func narrowsPeer(old, next *api.WireguardAccount) bool {
	if old == nil || !strings.EqualFold(old.PublicKey, next.PublicKey) || !strings.EqualFold(old.PreSharedKey, next.PreSharedKey) {
		return false
	}
	for _, cidr := range next.AllowedIPs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || !slices.ContainsFunc(old.AllowedIPs, func(previous string) bool {
			pool, err := netip.ParsePrefix(previous)
			return err == nil && pool.Bits() <= prefix.Bits() && pool.Contains(prefix.Addr())
		}) {
			return false
		}
	}
	return true
}

// Share a bounded cleanup window across removals and policy reductions.
// Limit individual calls so a stalled RPC cannot consume the entire window.
func (x *Xray) applyChange(ctx context.Context, inbound *Inbound, email string, next api.Account, deadline *time.Time) error {
	// Only retry a lost reduction against a previously confirmed policy.
	// An older uncertain update may already have narrowed it further.
	var confirmedBeforeRPC bool
	if ctx.Err() == nil {
		if _, ok := next.(*api.WireguardAccount); ok {
			inbound.mu.RLock()
			_, confirmedBeforeRPC = inbound.clients[email].(*api.WireguardAccount)
			inbound.mu.RUnlock()
		}
		err := x.applyUser(ctx, inbound, email, next)
		if err == nil || ctx.Err() == nil {
			return err
		}
	}
	if next != nil {
		inbound.mu.RLock()
		current := inbound.clients[email]
		inbound.mu.RUnlock()
		if current == nil {
			return ctx.Err()
		}
		if peer, ok := next.(*api.WireguardAccount); ok {
			old, _ := committedAccount(current).(*api.WireguardAccount)
			_, uncertain := current.(uncertainPeer)
			switch {
			case old == nil || old.PublicKey != peer.PublicKey:
				return ctx.Err()
			case old.PreSharedKey != "" && peer.PreSharedKey != "" && !strings.EqualFold(old.PreSharedKey, peer.PreSharedKey):
				// Revoke the old PSK without installing the replacement.
				next = nil
			case (uncertain && !confirmedBeforeRPC) || !narrowsPeer(old, peer):
				return ctx.Err()
			}
		} else {
			// A rotation still revokes the old credential. Skip fresh grants.
			next = nil
		}
	}
	if deadline.IsZero() {
		*deadline = time.Now().Add(5 * time.Second)
	}
	if remaining := time.Until(*deadline); remaining > 0 {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), min(remaining, time.Second))
		defer cancel()
		// Xray replaces AllowedIPs by public key. Another email may have
		// taken over the key since this email's last confirmed update.
		peer, add := next.(*api.WireguardAccount)
		if !add || narrowsPeer(x.handler.LiveWireguardPeer(cleanup, inbound.Tag, email), peer) {
			if err := x.applyUser(cleanup, inbound, email, next); err == nil {
				return nil
			}
		}
	}
	inbound.excludeRevokedUser(email)
	return ctx.Err()
}

func (inbound *Inbound) excludeRevokedUser(email string) {
	// Even when the live removal cannot finish, a restart must revoke access.
	// WireGuard adds are keyed by public key. Remember to remove by email
	// before a future grant so a still-live old key cannot survive rotation.
	inbound.mu.Lock()
	if inbound.Protocol == Wireguard {
		if inbound.clients == nil {
			inbound.clients = make(map[string]api.Account)
		}
		inbound.clients[email] = nil
	} else {
		delete(inbound.clients, email)
	}
	inbound.mu.Unlock()
}

func (x *Xray) SyncUser(ctx context.Context, user *common.User) error {
	x.syncMu.Lock()
	defer x.syncMu.Unlock()

	// The request may have been abandoned while it queued behind a restart or
	// another sync; running it now would only cause pointless work.
	if err := ctx.Err(); err != nil {
		return err
	}

	proxySetting, invalid := setupUserAccount(user)

	inbounds := x.config.InboundConfigs

	var errMessage strings.Builder
	var grantFailed, removalFailed, unreachable bool
	var deadline time.Time

	userInbounds := user.GetInbounds()

	for _, inbound := range inbounds {
		if inbound.exclude || !inbound.canHoldUsers() {
			continue
		}

		if cause := invalid[inbound.Protocol]; cause != nil && slices.Contains(userInbounds, inbound.Tag) {
			err := fmt.Errorf("%s user %s on inbound %s: %w", inbound.Protocol, user.GetEmail(), inbound.Tag, cause)
			log.Println(err)
			errMessage.WriteString("\n" + err.Error())
			continue
		}

		account, isActive := isActiveInbound(inbound, userInbounds, proxySetting)
		if isActive && inbound.hasAccount(account) {
			continue
		}
		if err := x.applyChange(ctx, inbound, user.GetEmail(), account, &deadline); err != nil && ctx.Err() == nil {
			// Keep going through this user's inbounds, so each failed
			// revocation still leaves its restart marker.
			if backend.IsRetryLater(err) {
				unreachable = true
			} else if _, ok := err.(backend.UserRemovalError); !isActive || ok {
				removalFailed = true
			} else {
				grantFailed = true
			}
			errMessage.WriteString("\n" + err.Error())
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if unreachable {
		return backend.RetryLater(errors.New("xray unreachable, failed to sync user:" + errMessage.String()))
	}
	if grantFailed {
		return errors.New("failed to add user:" + errMessage.String())
	}
	if removalFailed {
		return backend.UserRemovalError("failed to remove user:" + errMessage.String())
	}
	if errMessage.Len() != 0 {
		return backend.UserValidationError("failed to add user:" + errMessage.String())
	}
	return nil
}

func (x *Xray) SyncUsers(ctx context.Context, users []*common.User) error {
	x.syncMu.Lock()
	defer x.syncMu.Unlock()

	// The request may have been abandoned while it queued behind a restart or
	// another sync; running it now would only cause pointless work.
	if err := ctx.Err(); err != nil {
		return err
	}

	candidate, err := x.config.cloneForSync(users)
	if err != nil {
		return err
	}

	if err := x.syncUsersLive(ctx, candidate); err != nil {
		log.Printf("full sync restarts xray: %v", err)
		return x.applyConfigWithRestart(ctx, candidate)
	}
	return nil
}

func (x *Xray) applyConfigWithRestart(ctx context.Context, candidate *Config) error {
	previous := x.config

	if err := x.restartCoreWithConfig(candidate); err != nil {
		if restoreErr := x.restorePreviousConfig(previous); restoreErr != nil {
			return fmt.Errorf("%w; failed to restore previous xray config: %v", err, restoreErr)
		}
		return err
	}

	// The new core is already booting. Rolling back because the panel gave up
	// on its RPC timeout would restart xray a second time and leave it on the
	// old users, so wait for it regardless; Shutdown still ends the wait, since
	// checkXrayStatus sees the core stop.
	readyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fullSyncReadyTimeout)
	defer cancel()
	if err := x.checkXrayStatus(readyCtx); err != nil {
		if restoreErr := x.restorePreviousConfig(previous); restoreErr != nil {
			return fmt.Errorf("%w; failed to restore previous xray config: %v", err, restoreErr)
		}
		return err
	}

	x.setConfig(candidate)
	return nil
}

func (x *Xray) restorePreviousConfig(previous *Config) error {
	if previous == nil {
		return errors.New("previous xray config is nil")
	}

	log.Println("restoring previous xray config after failed restart")
	if err := x.restartCoreWithConfig(previous); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := x.checkXrayStatus(ctx); err != nil {
		return err
	}

	x.setConfig(previous)
	return nil
}

func (x *Xray) UpdateUsers(ctx context.Context, users []*common.User) error {
	x.syncMu.Lock()
	defer x.syncMu.Unlock()

	// The request may have been abandoned while it queued behind a restart or
	// another sync; running it now would only cause pointless work.
	if err := ctx.Err(); err != nil {
		return err
	}

	inboundByTag, updates := x.config.buildInboundUpdates(users)
	var errMessage strings.Builder
	unreachable := false
	record := func(err error) {
		if err != nil && ctx.Err() == nil {
			unreachable = unreachable || backend.IsRetryLater(err)
			errMessage.WriteString("\n" + err.Error())
		}
	}

	var deadline time.Time
	for tag, update := range updates {
		inbound := inboundByTag[tag]
		for email := range update.removeEmailSet {
			record(x.applyChange(ctx, inbound, email, nil, &deadline))
		}
	}
	for tag, update := range updates {
		inbound := inboundByTag[tag]
		for _, err := range update.errors {
			errMessage.WriteString("\n" + err.Error())
		}
		for _, account := range inbound.changedAccounts(update.accounts) {
			record(x.applyChange(ctx, inbound, account.GetEmail(), account, &deadline))
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if errMessage.String() != "" {
		err := errors.New("failed to update users:" + errMessage.String())
		if unreachable {
			return backend.RetryLater(err)
		}
		return err
	}

	return nil
}

func (x *Xray) UpdateUsersAndRestart(ctx context.Context, users []*common.User) error {
	x.syncMu.Lock()
	defer x.syncMu.Unlock()

	// The request may have been abandoned while it queued behind a restart or
	// another sync; running it now would only cause pointless work.
	if err := ctx.Err(); err != nil {
		return err
	}

	candidate, err := x.config.Clone()
	if err != nil {
		return err
	}

	hasUpdates, validationErr := candidate.updateUsers(users)
	if validationErr != nil && !hasUpdates {
		return validationErr
	}
	if err := x.applyConfigWithRestart(ctx, candidate); err != nil {
		return err
	}
	return validationErr
}
