package wireguard

import (
	"context"
	"fmt"

	"github.com/pasarguard/node/common"
)

// SyncUser synchronizes a single user to the WireGuard interface.
// Each user has a single key/IP pair (/32 for IPv4, /128 for IPv6).
func (wg *WireGuard) SyncUser(ctx context.Context, user *common.User) error {
	if user == nil {
		return fmt.Errorf("user is nil")
	}

	wg.syncMu.Lock()
	defer wg.syncMu.Unlock()

	return wg.syncUsersPartialReconcile(ctx, []*common.User{user})
}

// SyncUsers synchronizes multiple users to the WireGuard interface.
func (wg *WireGuard) SyncUsers(ctx context.Context, users []*common.User) error {
	wg.syncMu.Lock()
	defer wg.syncMu.Unlock()

	return wg.syncUsersFull(ctx, users)
}

// UpdateUsers performs partial reconciliation for users provided in the request.
func (wg *WireGuard) UpdateUsers(ctx context.Context, users []*common.User) error {
	wg.syncMu.Lock()
	defer wg.syncMu.Unlock()

	return wg.syncUsersPartialReconcile(ctx, users)
}

// UpdateUsersAndRestart applies targeted user updates, then rebuilds the full
// peer snapshot so interface-wide settings like keepalive are reapplied to all peers.
func (wg *WireGuard) UpdateUsersAndRestart(ctx context.Context, users []*common.User) error {
	wg.syncMu.Lock()
	defer wg.syncMu.Unlock()

	if err := wg.syncUsersPartialReconcile(ctx, users); err != nil {
		return err
	}

	return wg.restartLocked()
}
