package controller

import (
	"context"
	"fmt"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/common"
)

// BuildUsersFromChunks orders chunked user payloads by their index and returns a single slice.
func BuildUsersFromChunks(chunks map[uint64][]*common.User, lastIndex uint64, sawLast bool) ([]*common.User, error) {
	if !sawLast {
		return nil, fmt.Errorf("missing final chunk indicator")
	}

	total := 0
	for i := uint64(0); i <= lastIndex; i++ {
		chunkUsers, ok := chunks[i]
		if !ok {
			return nil, fmt.Errorf("missing chunk index %d", i)
		}
		total += len(chunkUsers)
	}

	if total == 0 {
		return nil, fmt.Errorf("no users received")
	}

	users := make([]*common.User, 0, total)
	for i := uint64(0); i <= lastIndex; i++ {
		users = append(users, chunks[i]...)
	}
	return users, nil
}

// ApplyChunkedUserUpdate applies chunked user payloads as targeted deltas.
// Full replacement sync is handled by SyncUsers; this path must not restart
// the core for large queued user updates.
func ApplyChunkedUserUpdate(ctx context.Context, back backend.Backend, users []*common.User) error {
	return back.UpdateUsers(ctx, users)
}
