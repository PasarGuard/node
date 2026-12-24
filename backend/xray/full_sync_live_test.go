package xray

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/protocol"

	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/config"
	"github.com/pasarguard/node/pkg/netutil"
)

func startSessionCore(t *testing.T, users ...*common.User) (*Xray, int) {
	t.Helper()
	port := netutil.FindFreePort()
	xrayConfig, err := NewConfig(fmt.Sprintf(sessionTestConfig, port), nil)
	if err != nil {
		t.Fatal(err)
	}
	back, err := New(context.Background(), xrayConfig, users, netutil.FindFreePort(), netutil.FindFreePort(), &config.Config{
		XrayExecutablePath: executablePath, XrayAssetsPath: assetsPath, GeneratedConfigPath: configPath, LogBufferSize: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(back.Shutdown)
	return back, port
}

func TestFullSyncAppliesTheSnapshotWithoutARestart(t *testing.T) {
	source := startByteSource(t)
	ids := map[string]uuid.UUID{"alice": uuid.New(), "bob": uuid.New(), "carol": uuid.New()}
	user := func(name string) *common.User { return sessionUser(name, ids[name], sessionTestInbound) }
	back, port := startSessionCore(t, user("alice"), user("bob"))

	stream := openVlessStream(t, port, ids["alice"], source)
	requireFlowing(t, stream, "before the sync")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := back.SyncUsers(ctx, []*common.User{user("alice"), user("carol")}); err != nil {
		t.Fatal(err)
	}

	requireFlowing(t, stream, "after a full sync that did not change its user")
	requireFlowing(t, openVlessStream(t, port, ids["carol"], source), "for a user the snapshot added")
	if received, _ := receive(openVlessStream(t, port, ids["bob"], source), time.Second); received != 0 {
		t.Fatalf("a user missing from the snapshot still received %d bytes", received)
	}
}

func TestLiveFullSyncGoesOnAfterAUserThatFails(t *testing.T) {
	x, service := newRecordingXray(t)
	candidate, err := x.config.cloneForSync([]*common.User{recordingUser("1", "vless"), recordingUser("2", "vless"), recordingUser("3", "vless")})
	if err != nil {
		t.Fatal(err)
	}
	service.lookup = &command.GetInboundUserResponse{}
	service.rejectNextAdd()

	err = x.applySnapshot(syncContext(t), candidate)

	if err == nil || !strings.Contains(err.Error(), "1 users failed") {
		t.Fatalf("expected one failed user, got %v", err)
	}
	if held := len(inboundClients(x.config, "vless")); held != 2 {
		t.Fatalf("the node remembers %d users, want the 2 that worked", held)
	}
}

func TestLiveFullSyncRemovesUsersTheNodeForgot(t *testing.T) {
	x, service := newRecordingXray(t)
	service.lookup = &command.GetInboundUserResponse{Users: []*protocol.User{{Email: "9"}}}

	if err := x.applySnapshot(syncContext(t), x.config); err != nil {
		t.Fatal(err)
	}
	if got := service.take(); len(got) == 0 || strings.Contains(strings.Join(got, " "), ":add") {
		t.Fatalf("a user that only the core knows was not removed: %v", got)
	}
}

func inboundClients(c *Config, tag string) map[string]struct{} {
	held := map[string]struct{}{}
	for _, inbound := range c.InboundConfigs {
		if inbound.Tag == tag {
			for email := range inbound.clients {
				held[email] = struct{}{}
			}
		}
	}
	return held
}
