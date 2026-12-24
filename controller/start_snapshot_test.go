package controller

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/pasarguard/node/backend/xray/api"
	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/config"
	"github.com/pasarguard/node/pkg/netutil"
)

func TestStartOnARunningCoreAppliesItsUsers(t *testing.T) {
	if _, err := os.Stat("/usr/local/bin/xray"); err != nil {
		t.Skip("xray is not installed")
	}
	c := New(&config.Config{XrayExecutablePath: "/usr/local/bin/xray", XrayAssetsPath: "/usr/local/share/xray", GeneratedConfigPath: t.TempDir(), LogBufferSize: 100})
	c.apiPort, c.metricPort = netutil.FindFreePort(), netutil.FindFreePort()
	t.Cleanup(c.Disconnect)
	cfg := fmt.Sprintf(`{"inbounds":[{"tag":"in","listen":"127.0.0.1","port":%d,"protocol":"trojan","settings":{"clients":[]}}],"outbounds":[{"protocol":"freedom"}]}`, netutil.FindFreePort())
	user := func(n string) *common.User {
		return &common.User{Email: n, Inbounds: []string{"in"}, Proxies: &common.Proxy{Trojan: &common.Trojan{Password: n}}}
	}
	start := func(users ...*common.User) {
		c.LockControl()
		defer c.UnlockControl()
		if err := c.StartOrAttach(context.Background(), &common.Backend{Type: common.BackendType_XRAY, Config: cfg, Users: users}); err != nil {
			t.Fatal(err)
		}
	}
	start(user("1"), user("2"))
	start(user("1")) // user 2 was disabled while the panel could not reach the node
	h, err := api.NewXrayAPI(c.apiPort)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	absent, confirmed := h.InboundUserAbsent(context.Background(), "in", "2")
	if !absent || !confirmed {
		t.Fatalf("the disabled user is still on the running core (absent=%v confirmed=%v)", absent, confirmed)
	}
}
