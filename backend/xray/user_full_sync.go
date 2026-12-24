package xray

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/backend/xray/api"
	"github.com/pasarguard/node/common"
)

var _ backend.LiveUserSyncer = (*Xray)(nil)

// maxLiveSyncChanges bounds a live full sync: about 5 seconds of API calls. More changes need a restart.
const maxLiveSyncChanges = 20000

type userChange struct {
	inbound *Inbound
	email   string
	next    api.Account // nil removes the user
}

// SyncUsersLive applies a full snapshot without ever restarting the core.
func (x *Xray) SyncUsersLive(ctx context.Context, users []*common.User) error {
	x.syncMu.Lock()
	defer x.syncMu.Unlock()

	candidate, err := x.config.cloneForSync(users)
	if err != nil {
		return err
	}
	return x.syncUsersLive(ctx, candidate)
}

func (x *Xray) syncUsersLive(ctx context.Context, candidate *Config) error {
	if x.handler == nil || x.core == nil || !x.core.Started() {
		return errors.New("xray is not running")
	}
	return x.applySnapshot(ctx, candidate)
}

// applySnapshot makes the running core hold the users of the candidate, through its API, so that open
// connections stay. A user that fails does not hold back the others. The caller holds syncMu.
func (x *Xray) applySnapshot(ctx context.Context, candidate *Config) error {
	// As with a restart, the sync runs to the end even when the panel stops waiting for it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fullSyncReadyTimeout)
	defer cancel()

	var removals, grants []userChange
	for i, inbound := range x.config.InboundConfigs {
		if inbound.exclude || !inbound.canHoldUsers() {
			continue
		}
		// Compare with what the core holds, not only with what the node remembers.
		live, err := x.handler.InboundEmails(ctx, inbound.Tag)
		if err != nil {
			return fmt.Errorf("list the users of inbound %s: %w", inbound.Tag, err)
		}
		wanted := candidate.InboundConfigs[i].clients
		for email := range live {
			if _, keep := wanted[email]; !keep {
				removals = append(removals, userChange{inbound: inbound, email: email})
			}
		}
		inbound.forgetUsersExcept(wanted, live)
		for email, account := range wanted {
			if _, held := live[email]; !held || !inbound.hasAccount(account) {
				grants = append(grants, userChange{inbound, email, account})
			}
		}
	}
	if changes := len(removals) + len(grants); changes > maxLiveSyncChanges {
		return fmt.Errorf("%d changes are too many to apply live", changes)
	}

	var firstErr error
	failed := 0
	// Removals first: a WireGuard key or address can move from one user to another.
	for _, change := range append(removals, grants...) {
		err := x.applyUser(ctx, change.inbound, change.email, change.next)
		if err == nil {
			continue
		}
		if firstErr == nil {
			firstErr = fmt.Errorf("user %s on inbound %s: %w", change.email, change.inbound.Tag, err)
		}
		if failed++; ctx.Err() != nil || backend.IsRetryLater(err) {
			break // the core does not answer
		}
	}
	if firstErr != nil {
		return fmt.Errorf("%d users failed, the first: %w", failed, firstErr)
	}
	if len(removals)+len(grants) > 0 {
		log.Printf("full sync without a restart: %d removed, %d added or changed", len(removals), len(grants))
	}
	return nil
}

// forgetUsersExcept drops remembered users that are neither wanted nor on the core: there is nothing to remove.
func (i *Inbound) forgetUsersExcept(wanted map[string]api.Account, live map[string]struct{}) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for email := range i.clients {
		_, keep := wanted[email]
		if _, held := live[email]; !keep && !held {
			delete(i.clients, email)
		}
	}
}
