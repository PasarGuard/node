package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/config"
)

type liveSyncStub struct {
	stubBackend
	users []*common.User
}

func (s *liveSyncStub) SyncUsersLive(_ context.Context, users []*common.User) error {
	s.users = users
	return errors.New("one user failed")
}

func TestStartWithTheSameConfigAppliesItsUsersWithoutARestart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		users []*common.User
	}{{"snapshot", []*common.User{{Email: "1"}}}, {"users sent separately", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(config.NewTestConfig(t.TempDir(), uuid.New()))
			t.Cleanup(c.Disconnect)
			running := &liveSyncStub{}
			running.started.Store(true)
			c.backend = running
			c.activeData = &common.Backend{Type: common.BackendType_XRAY, Config: "cfg"}

			c.LockControl()
			err := c.StartOrAttach(context.Background(), &common.Backend{Type: common.BackendType_XRAY, Config: "cfg", Users: tc.users})
			c.UnlockControl()

			if err != nil || running.shutdowns.Load() != 0 {
				t.Fatalf("a failed user must not fail or restart the backend: err=%v shutdowns=%d", err, running.shutdowns.Load())
			}
			if len(running.users) != len(tc.users) {
				t.Fatalf("applied %d users, want %d", len(running.users), len(tc.users))
			}
		})
	}
}
