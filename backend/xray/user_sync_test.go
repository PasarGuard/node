package xray

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/backend/xray/api"
	"github.com/pasarguard/node/common"
)

const recordingInbounds = `{"inbounds":[
	{"tag":"vless","protocol":"vless","settings":{"clients":[],"decryption":"none"}},
	{"tag":"vmess","protocol":"vmess","settings":{"clients":[]}},
	{"tag":"trojan","protocol":"trojan","settings":{"clients":[]}},
	{"tag":"ss","protocol":"shadowsocks","settings":{"clients":[],"method":"aes-128-gcm","network":"tcp,udp"}},
	{"tag":"ss2022","protocol":"shadowsocks","settings":{"clients":[],"method":"2022-blake3-aes-128-gcm","password":"MDEyMzQ1Njc4OWFiY2RlZg==","network":"tcp,udp"}},
	{"tag":"hysteria","protocol":"hysteria","settings":{"clients":[]}}
]}`

var recordingTags = []string{"vless", "vmess", "trojan", "ss", "ss2022", "hysteria"}

type recordingInboundService struct {
	command.UnimplementedHandlerServiceServer
	mu                sync.Mutex
	operations        []string
	failAdds          int
	commitBeforeError bool
	failRemoves       int
	cancelOnAdd       context.CancelFunc
	cancelOnRemove    context.CancelFunc
	stallRetry        bool
	addErr            error
	removeErr         error
	lookup            *command.GetInboundUserResponse
}

func (s *recordingInboundService) AlterInbound(ctx context.Context, request *command.AlterInboundRequest) (*command.AlterInboundResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	operation := request.GetOperation().GetType()
	switch {
	case strings.HasSuffix(operation, ".AddUserOperation"):
		operation = "add"
	case strings.HasSuffix(operation, ".RemoveUserOperation"):
		operation = "remove"
	}
	s.operations = append(s.operations, request.GetTag()+":"+operation)

	if operation == "add" && s.cancelOnAdd != nil {
		s.cancelOnAdd()
		s.cancelOnAdd = nil
		return nil, context.Canceled
	}
	if operation == "add" && s.failAdds > 0 {
		s.failAdds--
		if s.commitBeforeError {
			op, err := request.Operation.GetInstance()
			if err != nil {
				return nil, err
			}
			s.lookup = &command.GetInboundUserResponse{Users: []*protocol.User{op.(*command.AddUserOperation).User}}
		}
		if s.addErr != nil {
			return nil, s.addErr
		}
		return nil, errors.New("add rejected")
	}
	if operation == "remove" && s.cancelOnRemove != nil {
		s.cancelOnRemove()
		s.cancelOnRemove = nil
	} else if operation == "remove" && s.stallRetry {
		s.stallRetry = false
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if operation == "remove" && s.failRemoves > 0 {
		s.failRemoves--
		if s.removeErr != nil {
			return nil, s.removeErr
		}
		return nil, errors.New("remove rejected")
	}
	return &command.AlterInboundResponse{}, nil
}

func (s *recordingInboundService) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	operations := s.operations
	s.operations = nil
	slices.Sort(operations)
	return operations
}

func (s *recordingInboundService) rejectNextAdd() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failAdds++
}

func (s *recordingInboundService) rejectNextRemove() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failRemoves++
}

func newRecordingXray(t *testing.T) (*Xray, *recordingInboundService) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	service := &recordingInboundService{}
	server := grpc.NewServer()
	command.RegisterHandlerServiceServer(server, service)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	handler, err := api.NewXrayAPI(listener.Addr().(*net.TCPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(handler.Close)

	cfg, err := NewConfig(recordingInbounds, nil)
	if err != nil {
		t.Fatal(err)
	}

	return &Xray{config: cfg, handler: handler}, service
}

func recordingUser(email string, inbounds ...string) *common.User {
	return &common.User{
		Email:    email,
		Inbounds: inbounds,
		Proxies: &common.Proxy{
			Vmess:       &common.Vmess{Id: "6f1c6c5e-3f59-4a0e-9d8a-2b4f1c9d7e10"},
			Vless:       &common.Vless{Id: "0b6f2a4e-6a54-4a51-9a3a-6f1e2b1f7c11", Flow: "xtls-rprx-vision"},
			Trojan:      &common.Trojan{Password: "example-trojan-key"},
			Shadowsocks: &common.Shadowsocks{Password: "example-shadowsocks-key", Method: "aes-128-gcm"},
			Hysteria:    &common.Hysteria{Auth: "hysteria secret"},
		},
	}
}

func operations(pairs ...string) []string {
	slices.Sort(pairs)
	return pairs
}

func replaced(tags ...string) []string {
	var pairs []string
	for _, tag := range tags {
		pairs = append(pairs, tag+":remove", tag+":add")
	}
	return pairs
}

func removed(tags ...string) []string {
	var pairs []string
	for _, tag := range tags {
		pairs = append(pairs, tag+":remove")
	}
	return pairs
}

func assertOperations(t *testing.T, got []string, want []string) {
	t.Helper()

	if !slices.Equal(got, want) {
		t.Fatalf("operations sent to xray:\n got  %v\n want %v", got, want)
	}
}

func syncContext(t *testing.T) context.Context {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestSyncUserLeavesAnUnchangedUserAlone(t *testing.T) {
	x, service := newRecordingXray(t)
	ctx := syncContext(t)
	user := recordingUser("1.alice", recordingTags...)

	if err := x.SyncUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), operations(replaced(recordingTags...)...))

	if err := x.SyncUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), nil)
}

func TestSyncUserLeavesAUserLoadedAtStartupAlone(t *testing.T) {
	x, service := newRecordingXray(t)
	ctx := syncContext(t)
	user := recordingUser("1.alice", recordingTags...)

	x.config.syncUsers([]*common.User{user})

	if err := x.SyncUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), nil)
}

func TestSyncUserReplacesOnlyTheAccountThatChanged(t *testing.T) {
	x, service := newRecordingXray(t)
	ctx := syncContext(t)
	user := recordingUser("1.alice", recordingTags...)

	if err := x.SyncUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	service.take()

	user.Proxies.Trojan.Password = "rotated trojan secret"
	if err := x.SyncUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), operations(replaced("trojan")...))
}

func TestSyncUserRemovesAUserFromTheInboundsTheyLeave(t *testing.T) {
	x, service := newRecordingXray(t)
	ctx := syncContext(t)

	if err := x.SyncUser(ctx, recordingUser("1.alice", recordingTags...)); err != nil {
		t.Fatal(err)
	}
	service.take()

	if err := x.SyncUser(ctx, recordingUser("1.alice", "vless", "trojan")); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), operations(removed("vmess", "ss", "ss2022", "hysteria")...))

	if err := x.SyncUser(ctx, recordingUser("1.alice")); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), operations(removed(recordingTags...)...))
}

func TestSyncUserRetriesAnAddThatFailed(t *testing.T) {
	x, service := newRecordingXray(t)
	ctx := syncContext(t)
	user := recordingUser("1.alice", "vless")

	service.rejectNextAdd()
	if err := x.SyncUser(ctx, user); err == nil {
		t.Fatal("a rejected add was not reported")
	}
	service.take()

	if err := x.SyncUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), operations(append(replaced("vless"), removed("vmess", "trojan", "ss", "ss2022", "hysteria")...)...))

	if err := x.SyncUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), operations(removed("vmess", "trojan", "ss", "ss2022", "hysteria")...))
}

func TestUpdateUsersLeavesUnchangedUsersAlone(t *testing.T) {
	x, service := newRecordingXray(t)
	ctx := syncContext(t)
	alice := recordingUser("1.alice", "vless", "trojan")
	bob := recordingUser("2.bob", "vless", "trojan")

	if err := x.UpdateUsers(ctx, []*common.User{alice, bob}); err != nil {
		t.Fatal(err)
	}
	service.take()

	bob.Proxies.Vless.Id = "9c3e8f5a-1b2d-4c6e-8f0a-3d5b7c9e1f21"
	carol := recordingUser("3.carol")
	if err := x.UpdateUsers(ctx, []*common.User{alice, bob, carol}); err != nil {
		t.Fatal(err)
	}

	assertOperations(t, service.take(), operations(
		"vless:remove", "vless:remove", "vless:add",
		"trojan:remove",
		"vmess:remove", "vmess:remove", "vmess:remove",
		"ss:remove", "ss:remove", "ss:remove",
		"ss2022:remove", "ss2022:remove", "ss2022:remove",
		"hysteria:remove", "hysteria:remove", "hysteria:remove",
	))
}

func TestUpdateUsersRetriesAnAddThatFailed(t *testing.T) {
	x, service := newRecordingXray(t)
	ctx := syncContext(t)
	users := []*common.User{recordingUser("1.alice", "trojan")}

	service.rejectNextAdd()
	if err := x.UpdateUsers(ctx, users); err == nil {
		t.Fatal("a rejected add was not reported")
	}
	service.take()

	if err := x.UpdateUsers(ctx, users); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), operations(append(replaced("trojan"), removed("vless", "vmess", "ss", "ss2022", "hysteria")...)...))

	if err := x.UpdateUsers(ctx, users); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), operations(removed("vless", "vmess", "ss", "ss2022", "hysteria")...))
}

const recordingInboundsWithoutUsers = `{"inbounds":[
	{"tag":"vless","protocol":"vless","settings":{"clients":[],"decryption":"none"}},
	{"tag":"tunnel","protocol":"dokodemo-door","settings":{"address":"127.0.0.1","port":80}},
	{"tag":"socks","protocol":"socks","settings":{"auth":"noauth"}},
	{"tag":"http","protocol":"http","settings":{}}
]}`

func TestCanHoldUsersOnlyExcludesProtocolsWithoutUsers(t *testing.T) {
	// Every inbound protocol Xray accepts, plus one it does not know yet. A
	// protocol that is not known to lack users counts as holding them, so
	// removals reach a protocol the node starts managing without a change here.
	for protocol, want := range map[string]bool{
		Vmess:               true,
		Vless:               true,
		Trojan:              true,
		Shadowsocks:         true,
		Hysteria:            true,
		Wireguard:           true,
		"masque":            true,
		"some-new-protocol": true,
		"dokodemo-door":     false,
		"tunnel":            false,
		"socks":             false,
		"mixed":             false,
		"http":              false,
		"tun":               false,
		"Dokodemo-Door":     false,
		"SOCKS":             false,
	} {
		inbound := &Inbound{Protocol: protocol}
		if got := inbound.canHoldUsers(); got != want {
			t.Errorf("canHoldUsers() for protocol %q = %v, want %v", protocol, got, want)
		}
	}
}

func TestUserSyncsSkipInboundsThatCannotHoldUsers(t *testing.T) {
	x, service := newRecordingXray(t)
	ctx := syncContext(t)

	cfg, err := NewConfig(recordingInboundsWithoutUsers, nil)
	if err != nil {
		t.Fatal(err)
	}
	// ApplyAPI adds the node's own API_INBOUND (dokodemo-door).
	if err := cfg.ApplyAPI(10085, 10086); err != nil {
		t.Fatal(err)
	}
	x.config = cfg

	alice := recordingUser("1.alice", "vless")
	bob := recordingUser("2.bob")
	if err := x.UpdateUsers(ctx, []*common.User{alice, bob}); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), operations("vless:remove", "vless:add", "vless:remove"))

	if err := x.SyncUser(ctx, bob); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), operations("vless:remove"))
}

func TestCloneForSyncKeepsRollbackAndExcludedUsers(t *testing.T) {
	managed := &Inbound{Tag: "managed", Protocol: Trojan}
	manual := &Inbound{Tag: "manual", Protocol: Trojan}
	cfg := &Config{InboundConfigs: []*Inbound{managed, manual}}
	cfg.syncUsers([]*common.User{recordingUser("old", "managed", "manual")})
	manual.exclude = true
	users := []*common.User{recordingUser("new", "managed", "managed", "manual"), recordingUser("other", "unknown")}
	next, err := cfg.cloneForSync(users)
	if err != nil {
		t.Fatal(err)
	}
	if len(managed.clients) != 1 || managed.clients["old"] == nil {
		t.Fatal("live users were changed")
	}
	if got := next.InboundConfigs[0].clients; len(got) != 1 || got["new"] == nil {
		t.Fatal("managed users were not replaced")
	}
	if got := next.InboundConfigs[1].clients; len(got) != 1 || got["old"] == nil || got["old"] == manual.clients["old"] {
		t.Fatal("manual user not preserved independently")
	}
	_, updates := cfg.buildInboundUpdates(users)
	update := updates["managed"]
	if len(updates) != 1 || len(update.accounts) != 1 || update.accounts[0].GetEmail() != "new" {
		t.Fatal("unexpected delta assignments")
	}
	if _, ok := update.removeEmailSet["other"]; !ok {
		t.Fatal("missing removal for unassigned user")
	}
}

func TestFullSyncSharedAccountsRespectInboundOverrides(t *testing.T) {
	a := &Inbound{Tag: "a", Protocol: Vless, Settings: map[string]any{"flow": "override"}}
	b := &Inbound{Tag: "b", Protocol: Vless}
	cfg := &Config{InboundConfigs: []*Inbound{a, b}}
	user := recordingUser("alice", "a", "b")
	cfg.syncUsers([]*common.User{user})
	original := b.clients["alice"]
	if original == nil || a.clients["alice"] != original {
		t.Fatal("expected a shared VLESS account")
	}
	if got := accountForAPI(a, original).(*api.VlessAccount).Flow; got != "override" {
		t.Fatalf("override flow = %q", got)
	}
	if got := accountForAPI(b, original).(*api.VlessAccount).Flow; got != user.GetProxies().GetVless().GetFlow() {
		t.Fatalf("shared flow changed to %q", got)
	}
	a.removeUser("alice")
	if b.clients["alice"] != original {
		t.Fatal("removal affected another inbound")
	}
}

func TestInvalidUUIDKeepsLiveAccount(t *testing.T) {
	x, s := newRecordingXray(t)
	user := recordingUser("alice", recordingTags...)
	x.config.syncUsers([]*common.User{user})
	user.Proxies.Vless.Id = "bad"
	if err := x.SyncUser(t.Context(), user); err == nil {
		t.Fatal("expected invalid UUID error")
	}
	assertOperations(t, s.take(), nil)
	if _, ok := cachedClient(x, "vless", "alice"); !ok {
		t.Fatal("lost valid VLESS account")
	}
}

func (s *recordingInboundService) GetInboundUsers(_ context.Context, req *command.GetInboundUserRequest) (*command.GetInboundUserResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.operations = append(s.operations, req.Tag+":lookup:"+req.Email)
	if s.lookup == nil {
		return nil, errors.New("lookup failed")
	}
	return s.lookup, nil
}

func TestReconcileFailedRemoval(t *testing.T) {
	for _, tc := range []struct {
		name   string
		lookup *command.GetInboundUserResponse
	}{
		{"present", &command.GetInboundUserResponse{Users: []*protocol.User{{Email: "alice"}}}},
		{"unconfirmed", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, s := newRecordingXray(t)
			x.config.InboundConfigs = x.config.InboundConfigs[:1]
			user := recordingUser("alice", "vless")
			x.config.syncUsers([]*common.User{user})
			user.Proxies.Vless.Flow = ""
			s.lookup = tc.lookup
			s.rejectNextRemove()
			if err := x.SyncUser(t.Context(), user); err == nil || !strings.Contains(err.Error(), "remove rejected") {
				t.Fatalf("expected removal error, got %v", err)
			}
			assertOrdered(t, s.takeOrdered(), "vless:remove", "vless:lookup:alice")
			// Xray encodes a missing user as a nil entry in the filtered response.
			s.mu.Lock()
			s.lookup = &command.GetInboundUserResponse{Users: []*protocol.User{nil}}
			s.mu.Unlock()
			s.rejectNextRemove()
			if err := x.UpdateUsers(t.Context(), []*common.User{user}); err != nil {
				t.Fatal(err)
			}
			assertOrdered(t, s.takeOrdered(), "vless:remove", "vless:lookup:alice", "vless:add")
		})
	}
}

func TestWireguardAddOutcome(t *testing.T) {
	for _, code := range []codes.Code{codes.Unknown, codes.DeadlineExceeded, codes.Unavailable, codes.Canceled} {
		t.Run(code.String(), func(t *testing.T) {
			x, s := newWireguardXray(t)
			original := wireguardUser("alice", wireguardKey(1), "")
			x.config.syncUsers([]*common.User{original})
			s.addErr = status.Error(code, "add failed")
			s.rejectNextAdd()
			if err := x.SyncUser(t.Context(), wireguardUser("alice", wireguardKey(1), "", "10.0.0.3/32")); err == nil {
				t.Fatal("expected add failure")
			}
			assertOrdered(t, s.takeOrdered(), "wg:add")
			old, _ := cachedClient(x, "wg", "alice")
			if old == nil || x.config.InboundConfigs[0].hasAccount(old) != (code == codes.Unknown) {
				t.Fatal("incorrect cached peer state")
			}
			if err := x.UpdateUsers(t.Context(), []*common.User{original}); err != nil {
				t.Fatal(err)
			}
			if code == codes.Unknown {
				assertOrdered(t, s.takeOrdered())
			} else {
				assertOrdered(t, s.takeOrdered(), "wg:add")
			}
			if err := x.SyncUser(t.Context(), original); err != nil {
				t.Fatal(err)
			}
			assertOrdered(t, s.takeOrdered())
		})
	}
}

func TestInitialGrantSurvivesFailedCleanup(t *testing.T) {
	for _, batch := range []bool{false, true} {
		x, s := newRecordingXray(t)
		x.config.InboundConfigs = x.config.InboundConfigs[:1]
		user := recordingUser("alice", "vless")
		s.rejectNextRemove()
		var err error
		if batch {
			err = x.UpdateUsers(t.Context(), []*common.User{user})
		} else {
			err = x.SyncUser(t.Context(), user)
		}
		if err != nil {
			t.Fatal(err)
		}
		assertOrdered(t, s.takeOrdered(), "vless:remove", "vless:add")
		if err := x.SyncUser(t.Context(), user); err != nil {
			t.Fatal(err)
		}
		assertOrdered(t, s.takeOrdered())
	}
}

func TestUpdateUsersFinishesRevocationsAfterCancellation(t *testing.T) {
	x, s := newRecordingXray(t)
	x.config.InboundConfigs = x.config.InboundConfigs[:1]
	x.config.syncUsers([]*common.User{recordingUser("alice", "vless"), recordingUser("bob", "vless")})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.cancelOnRemove = cancel
	users := []*common.User{recordingUser("alice"), recordingUser("bob"), recordingUser("carol", "vless")}
	if err := x.UpdateUsers(ctx, users); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if got := s.take(); len(got) < 2 || slices.Contains(got, "vless:add") {
		t.Fatalf("unexpected operations: %v", got)
	}
	if len(x.config.InboundConfigs[0].clients) != 0 {
		t.Fatal("canceled batch left a revoked user in restart state")
	}
}

func TestSyncUserContinuesRevocationsAfterCancellation(t *testing.T) {
	x, s := newRecordingXray(t)
	x.config.syncUsers([]*common.User{recordingUser("alice", recordingTags...)})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.cancelOnRemove = cancel
	if err := x.SyncUser(ctx, recordingUser("alice")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	for _, inbound := range x.config.InboundConfigs {
		if len(inbound.clients) != 0 {
			t.Fatalf("%s still contains alice", inbound.Tag)
		}
	}
}

func TestStalledRemovalDoesNotBlockLaterRevocations(t *testing.T) {
	x, s := newRecordingXray(t)
	x.config.InboundConfigs = x.config.InboundConfigs[:1]
	x.config.syncUsers([]*common.User{recordingUser("alice", "vless"), recordingUser("bob", "vless"), recordingUser("carol", "vless")})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.cancelOnRemove = cancel
	s.stallRetry = true
	if err := x.UpdateUsers(ctx, []*common.User{recordingUser("alice"), recordingUser("bob"), recordingUser("carol")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if len(x.config.InboundConfigs[0].clients) != 0 || len(s.take()) < 3 {
		t.Fatal("outstanding revocations skipped")
	}
}

func TestExpiredCleanupExcludesPeerFromRestart(t *testing.T) {
	x, s := newWireguardXray(t)
	x.config.syncUsers([]*common.User{wireguardUser("alice", wireguardKey(1), "")})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	expired := time.Now().Add(-time.Second)
	inbound := x.config.InboundConfigs[0]
	if !errors.Is(x.applyChange(ctx, inbound, "alice", nil, &expired), context.Canceled) {
		t.Fatal("expected cancellation")
	}
	if peers := snapshotInboundForSerialization(inbound).Settings["peers"].([]*api.WireguardAccount); len(peers) != 0 {
		t.Fatal("restart would restore revoked peer")
	}
	if err := x.SyncUser(t.Context(), wireguardUser("alice", wireguardKey(2), "")); err != nil {
		t.Fatal(err)
	}
	assertOrdered(t, s.takeOrdered(), "wg:remove", "wg:add")
}

func TestUnconfirmedRemovalIsUserSpecific(t *testing.T) {
	x, s := newRecordingXray(t)
	s.rejectNextRemove()
	err := x.SyncUser(t.Context(), recordingUser("alice"))
	var removal backend.UserRemovalError
	if !errors.As(err, &removal) {
		t.Fatalf("expected user removal error, got %v", err)
	}
}

func TestAmbiguousWireguardRemoval(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		x, s := newWireguardXray(t)
		x.config.syncUsers([]*common.User{wireguardUser("alice", wireguardKey(1), "")})
		next := wireguardUser("alice", wireguardKey(2), "")
		requested := next
		if !rotate {
			requested = &common.User{Email: "alice"}
		}
		s.removeErr = status.Error(codes.Unavailable, "reply lost")
		s.rejectNextRemove()
		if err := x.SyncUser(t.Context(), requested); err == nil {
			t.Fatal("expected removal error")
		}
		assertOrdered(t, s.takeOrdered(), "wg:remove")
		clone, err := x.config.Clone()
		if err != nil {
			t.Fatal(err)
		}
		if peers := snapshotInboundForSerialization(clone.InboundConfigs[0]).Settings["peers"].([]*api.WireguardAccount); len(peers) != 0 {
			t.Fatal("restart would restore an unconfirmed peer")
		}
		x.setConfig(clone)
		if err := x.SyncUser(t.Context(), next); err != nil {
			t.Fatal(err)
		}
		assertOrdered(t, s.takeOrdered(), "wg:remove", "wg:add")
	}
}

func TestReplacementAfterLostRemovalReply(t *testing.T) {
	for _, batch := range []bool{false, true} {
		x, s := newRecordingXray(t)
		x.config.InboundConfigs = x.config.InboundConfigs[:1]
		user := recordingUser("alice", "vless")
		x.config.syncUsers([]*common.User{user})
		user.Proxies.Vless.Flow = ""
		s.removeErr = status.Error(codes.Unavailable, "reply lost")
		s.rejectNextRemove()
		var err error
		if batch {
			err = x.UpdateUsers(t.Context(), []*common.User{user})
		} else {
			err = x.SyncUser(t.Context(), user)
		}
		if err != nil {
			t.Fatal(err)
		}
		assertOrdered(t, s.takeOrdered(), "vless:remove", "vless:lookup:alice", "vless:add")
	}
}

func TestLostRemovalAndFailedAddRemainUserSpecific(t *testing.T) {
	x, s := newRecordingXray(t)
	x.config.InboundConfigs = x.config.InboundConfigs[:1]
	user := recordingUser("alice", "vless")
	x.config.syncUsers([]*common.User{user})
	user.Proxies.Vless.Flow = ""
	s.removeErr = status.Error(codes.DeadlineExceeded, "reply lost")
	s.rejectNextRemove()
	s.rejectNextAdd()
	err := x.SyncUser(t.Context(), user)
	var removal backend.UserRemovalError
	if !errors.As(err, &removal) || !strings.Contains(err.Error(), "add rejected") {
		t.Fatalf("expected stream-safe replacement error, got %v", err)
	}
	assertOrdered(t, s.takeOrdered(), "vless:remove", "vless:lookup:alice", "vless:add")
}

func TestCanceledWireguardReduction(t *testing.T) {
	for _, batch := range []bool{false, true} {
		x, s := newWireguardXray(t)
		wg := x.config.InboundConfigs[0]
		x.config.InboundConfigs = []*Inbound{{Protocol: Vless, Tag: "vless"}, wg}
		key := wireguardKey(1)
		old := wireguardUser("alice", key, "", "10.0.0.0/24")
		x.config.syncUsers([]*common.User{old})
		message, msgErr := wg.clients["alice"].Message()
		if msgErr != nil {
			t.Fatal(msgErr)
		}
		s.lookup = &command.GetInboundUserResponse{Users: []*protocol.User{{Email: "alice", Account: message}}}
		next := wireguardUser("alice", key, "", "10.0.0.2/32")
		ctx, cancel := context.WithCancel(t.Context())
		s.cancelOnRemove = cancel
		var err error
		if batch {
			err = x.UpdateUsers(ctx, []*common.User{next})
		} else {
			err = x.SyncUser(ctx, next)
		}
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
		if !slices.Contains(s.take(), "wg:add") {
			t.Fatalf("batch=%v: skipped reduction", batch)
		}
		peers := snapshotInboundForSerialization(wg).Settings["peers"].([]*api.WireguardAccount)
		if len(peers) != 1 || !slices.Equal(peers[0].AllowedIPs, next.Proxies.Wireguard.PeerIps) {
			t.Fatal("restart retained wider policy")
		}
	}
}

func TestCanceledWireguardPolicyLimits(t *testing.T) {
	x, s := newWireguardXray(t)
	inbound := x.config.InboundConfigs[0]
	key := wireguardKey(1)
	x.config.syncUsers([]*common.User{wireguardUser("alice", key, "", "10.0.0.0/24")})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var deadline time.Time
	for _, user := range []*common.User{
		wireguardUser("alice", key, "", "10.0.0.0/23"),
		wireguardUser("alice", wireguardKey(2), ""),
		wireguardUser("alice", key, wireguardKey(3)),
	} {
		account, err := api.NewWireguardAccount(user)
		if err != nil {
			t.Fatal(err)
		}
		x.applyChange(ctx, inbound, "alice", account, &deadline)
	}
	assertOrdered(t, s.takeOrdered())
	deadline = time.Now().Add(-time.Second)
	account, err := api.NewWireguardAccount(wireguardUser("alice", key, ""))
	if err != nil {
		t.Fatal(err)
	}
	x.applyChange(ctx, inbound, "alice", account, &deadline)
	if inbound.clients["alice"] != nil {
		t.Fatal("expired cleanup left wider policy eligible for restart")
	}
}

func TestRejectedCanceledCleanupExcludesPeerFromRestart(t *testing.T) {
	x, s := newWireguardXray(t)
	x.config.syncUsers([]*common.User{wireguardUser("alice", wireguardKey(1), "")})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.rejectNextRemove()
	inbound := x.config.InboundConfigs[0]
	var deadline time.Time
	err := x.applyChange(ctx, inbound, "alice", nil, &deadline)
	assertOrdered(t, s.takeOrdered(), "wg:remove")
	if peers := snapshotInboundForSerialization(inbound).Settings["peers"].([]*api.WireguardAccount); len(peers) != 0 {
		t.Fatal("restart would restore revoked peer")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

func TestCanceledRotationRevokesOldCredential(t *testing.T) {
	for _, batch := range []bool{false, true} {
		x, s := newRecordingXray(t)
		x.config.InboundConfigs = x.config.InboundConfigs[:3]
		x.config.syncUsers([]*common.User{recordingUser("alice", "vless", "trojan")})
		next := recordingUser("alice", "trojan")
		next.Proxies.Trojan.Password = "replacement"
		ctx, cancel := context.WithCancel(t.Context())
		s.cancelOnRemove = cancel
		var err error
		if batch {
			err = x.UpdateUsers(ctx, []*common.User{next})
		} else {
			err = x.SyncUser(ctx, next)
		}
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
		ops := s.take()
		if !slices.Contains(ops, "trojan:remove") || slices.Contains(ops, "trojan:add") || x.config.InboundConfigs[2].clients["alice"] != nil {
			t.Errorf("batch=%v: rotation did not revoke only the old credential: %v", batch, ops)
		}
	}
}

func TestCanceledCleanupCannotWidenUncertainPeer(t *testing.T) {
	x, s := newWireguardXray(t)
	key := wireguardKey(1)
	x.config.syncUsers([]*common.User{wireguardUser("alice", key, "", "10.0.0.0/24")})
	s.addErr = status.Error(codes.Unavailable, "lost reply")
	s.rejectNextAdd()
	if err := x.SyncUser(t.Context(), wireguardUser("alice", key, "", "10.0.0.2/32")); err == nil {
		t.Fatal("expected uncertain update")
	}
	assertOrdered(t, s.takeOrdered(), "wg:add")
	next, err := api.NewWireguardAccount(wireguardUser("alice", key, "", "10.0.0.0/25"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	inbound := x.config.InboundConfigs[0]
	var deadline time.Time
	if err := x.applyChange(ctx, inbound, "alice", next, &deadline); !errors.Is(err, context.Canceled) {
		t.Errorf("expected deferred update, got %v", err)
	}
	if err := x.applyChange(ctx, inbound, "alice", nil, &deadline); err != nil {
		t.Fatal(err)
	}
	assertOrdered(t, s.takeOrdered(), "wg:remove")
}

func TestCanceledWireguardReductionAfterKeyTransfer(t *testing.T) {
	x, s := newWireguardXray(t)
	key := wireguardKey(1)
	for _, user := range []*common.User{
		wireguardUser("alice", key, "", "10.0.0.0/24"),
		wireguardUser("bob", key, "", "10.0.0.2/32"),
	} {
		if err := x.SyncUser(t.Context(), user); err != nil {
			t.Fatal(err)
		}
	}
	assertOrdered(t, s.takeOrdered(), "wg:add", "wg:add")
	// The core now holds the key under Bob, so Alice's lookup is empty.
	s.lookup = &command.GetInboundUserResponse{Users: []*protocol.User{nil}}
	next, err := api.NewWireguardAccount(wireguardUser("alice", key, "", "10.0.0.0/25"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var deadline time.Time
	if err := x.applyChange(ctx, x.config.InboundConfigs[0], "alice", next, &deadline); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected deferred update, got %v", err)
	}
	assertOrdered(t, s.takeOrdered(), "wg:lookup:alice")
}

func TestCanceledWireguardPSKRotation(t *testing.T) {
	for _, batch := range []bool{false, true} {
		x, s := newWireguardXray(t)
		wg := x.config.InboundConfigs[0]
		x.config.InboundConfigs = []*Inbound{{Protocol: Vless, Tag: "vless"}, wg}
		key := wireguardKey(1)
		x.config.syncUsers([]*common.User{wireguardUser("alice", key, wireguardKey(2))})
		next := wireguardUser("alice", key, wireguardKey(3))
		ctx, cancel := context.WithCancel(t.Context())
		s.cancelOnRemove = cancel
		var err error
		if batch {
			err = x.UpdateUsers(ctx, []*common.User{next})
		} else {
			err = x.SyncUser(ctx, next)
		}
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
		ops := s.take()
		if !slices.Contains(ops, "wg:remove") || slices.Contains(ops, "wg:add") || wg.clients["alice"] != nil {
			t.Fatalf("batch=%v: expected removal only and no restart entry, got %v", batch, ops)
		}
	}
}

func TestUpdateUsersLastEmailWins(t *testing.T) {
	x, s := newRecordingXray(t)
	x.config.InboundConfigs = x.config.InboundConfigs[:1]
	grant, revoke := recordingUser("alice", "vless"), recordingUser("alice")
	x.config.syncUsers([]*common.User{grant})
	if err := x.UpdateUsers(t.Context(), []*common.User{revoke, grant}); err != nil {
		t.Fatal(err)
	}
	assertOrdered(t, s.takeOrdered())
	if err := x.UpdateUsers(t.Context(), []*common.User{grant, revoke}); err != nil {
		t.Fatal(err)
	}
	assertOrdered(t, s.takeOrdered(), "vless:remove")
	if len(x.config.InboundConfigs[0].clients) != 0 {
		t.Fatal("revoked user survived in restart state")
	}
}

func TestWireguardReductionCanceledDuringAdd(t *testing.T) {
	for _, verified := range []bool{false, true} {
		x, s := newWireguardXray(t)
		inbound := x.config.InboundConfigs[0]
		key := wireguardKey(1)
		x.config.syncUsers([]*common.User{wireguardUser("alice", key, "", "10.0.0.0/24")})
		next := wireguardUser("alice", key, "", "10.0.0.2/32")
		if verified {
			message, err := inbound.clients["alice"].Message()
			if err != nil {
				t.Fatal(err)
			}
			s.lookup = &command.GetInboundUserResponse{Users: []*protocol.User{{Email: "alice", Account: message}}}
		}
		ctx, cancel := context.WithCancel(t.Context())
		s.cancelOnAdd = cancel
		err := x.SyncUser(ctx, next)
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		peers := snapshotInboundForSerialization(inbound).Settings["peers"].([]*api.WireguardAccount)
		if verified {
			assertOrdered(t, s.takeOrdered(), "wg:add", "wg:lookup:alice", "wg:add")
			if len(peers) != 1 || !slices.Equal(peers[0].AllowedIPs, next.Proxies.Wireguard.PeerIps) {
				t.Fatal("reduction missing")
			}
		} else {
			assertOrdered(t, s.takeOrdered(), "wg:add", "wg:lookup:alice")
			if len(peers) != 0 {
				t.Fatal("unverified policy retained")
			}
		}
	}
}

func TestLostWireguardGrantRequiresRemovalBeforeRotation(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		x, s := newWireguardXray(t)
		if rotate {
			x.config.syncUsers([]*common.User{wireguardUser("alice", wireguardKey(1), "")})
		}
		s.addErr = status.Error(codes.Unavailable, "reply lost")
		s.rejectNextAdd()
		if err := x.SyncUser(t.Context(), wireguardUser("alice", wireguardKey(2), "")); err == nil {
			t.Fatal("expected lost reply")
		}
		s.takeOrdered()
		clone, err := x.config.Clone()
		if err != nil {
			t.Fatal(err)
		}
		x.setConfig(clone)
		if err := x.SyncUser(t.Context(), wireguardUser("alice", wireguardKey(3), "")); err != nil {
			t.Fatal(err)
		}
		assertOrdered(t, s.takeOrdered(), "wg:remove", "wg:add")
	}
}

func TestLostRevocationCannotRestoreCachedAccount(t *testing.T) {
	x, s := newRecordingXray(t)
	x.config.InboundConfigs = x.config.InboundConfigs[:1]
	user := recordingUser("alice", "vless")
	x.config.syncUsers([]*common.User{user})
	s.removeErr = status.Error(codes.Unavailable, "reply lost")
	s.rejectNextRemove()
	if err := x.SyncUser(t.Context(), recordingUser("alice")); err == nil {
		t.Fatal("expected unconfirmed removal")
	}
	s.takeOrdered()
	if _, ok := cachedClient(x, "vless", "alice"); ok {
		t.Error("restart would restore an unconfirmed revocation")
	}
	if err := x.SyncUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	assertOrdered(t, s.takeOrdered(), "vless:remove", "vless:add")
}

func TestAmbiguousPolicyChangesStayRestrictedAcrossClones(t *testing.T) {
	x, s := newWireguardXray(t)
	key := wireguardKey(1)
	x.config.syncUsers([]*common.User{wireguardUser("alice", key, "", "10.0.0.0/24")})
	s.addErr = status.Error(codes.Unavailable, "reply lost")
	for i, prefix := range []string{"10.0.0.2/32", "10.0.0.0/25", "10.0.0.3/32", "10.0.0.0/24"} {
		s.rejectNextAdd()
		if err := x.SyncUser(t.Context(), wireguardUser("alice", key, "", prefix)); err == nil {
			t.Fatal("expected lost reply")
		}
		clone, err := x.config.Clone()
		if err != nil {
			t.Fatal(err)
		}
		for _, cfg := range []*Config{x.config, clone} {
			peers := snapshotInboundForSerialization(cfg.InboundConfigs[0]).Settings["peers"].([]*api.WireguardAccount)
			if i < 2 {
				if len(peers) != 1 || !slices.Equal(peers[0].AllowedIPs, []string{"10.0.0.2/32"}) {
					t.Fatalf("wider restart after %s: %v", prefix, peers)
				}
			} else if len(peers) != 0 {
				t.Fatalf("incompatible policies retained after %s", prefix)
			}
		}
		x.setConfig(clone)
	}
	next := wireguardUser("alice", key, "", "10.0.0.3/32")
	if err := x.SyncUser(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	peers := snapshotInboundForSerialization(x.config.InboundConfigs[0]).Settings["peers"].([]*api.WireguardAccount)
	if len(peers) != 1 || !slices.Equal(peers[0].AllowedIPs, next.Proxies.Wireguard.PeerIps) {
		t.Fatal("successful retry did not confirm policy")
	}
}

// Xray answers the removal of an absent VLESS, VMess, Trojan or Shadowsocks
// user with "User x not found.". That answer is definite, so the removal
// from every inbound the user is not on must not cost a second lookup RPC.
func TestUpdateUsersSkipsLookupForAbsentUsers(t *testing.T) {
	x, service := newRecordingXray(t)
	ctx := syncContext(t)
	service.failRemoves = 1 << 20
	service.removeErr = errors.New("proxy/vless: User 1.alice not found.")

	if err := x.UpdateUsers(ctx, []*common.User{recordingUser("1.alice", "vless")}); err != nil {
		t.Fatal(err)
	}
	assertOperations(t, service.take(), operations(append(removed(recordingTags...), "vless:add")...))
	if _, ok := cachedClient(x, "vless", "1.alice"); !ok {
		t.Fatal("grant was not cached")
	}
}

func TestRemovalFoundNoUser(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{status.Error(codes.Unknown, "app/proxyman/command: failed to remove user > proxy/trojan: User 1.alice not found."), true},
		{status.Error(codes.Unknown, "proxy/masque: user 1.ALICE not found"), true},
		{status.Error(codes.Unknown, "User 1.bob not found."), false},
		{status.Error(codes.Unavailable, "User 1.alice not found."), false},
		{status.Error(codes.Unknown, "remove rejected"), false},
	} {
		if got := removalFoundNoUser(tc.err, "1.alice"); got != tc.want {
			t.Errorf("removalFoundNoUser(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// An unreachable core concerns every later user, so a revocation that fails
// with Unavailable must stop the user stream (retry-later) instead of being
// blamed on one user. Every inbound is still tried, so a restart cannot
// restore the revoked access. A definite rejection stays user-specific.
func TestRevocationFailureScope(t *testing.T) {
	for _, tc := range []struct {
		name        string
		removeErr   error
		retryLater  bool
		userSpecifc bool
	}{
		{"unreachable", status.Error(codes.Unavailable, "connection refused"), true, false},
		{"rejected", status.Error(codes.Unknown, "remove rejected"), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, service := newRecordingXray(t)
			ctx := syncContext(t)
			if err := x.SyncUser(ctx, recordingUser("1.alice", recordingTags...)); err != nil {
				t.Fatal(err)
			}
			service.take()
			service.failRemoves = 1 << 20
			service.removeErr = tc.removeErr

			err := x.SyncUser(ctx, recordingUser("1.alice"))
			if backend.IsRetryLater(err) != tc.retryLater || backend.IsUserSyncError(err) != tc.userSpecifc {
				t.Fatalf("err=%v retryLater=%v userSpecific=%v", err, backend.IsRetryLater(err), backend.IsUserSyncError(err))
			}
			ops := service.take()
			for _, tag := range recordingTags {
				if !slices.Contains(ops, tag+":remove") {
					t.Fatalf("revocation not attempted on %s: %v", tag, ops)
				}
			}
			if tc.retryLater {
				for _, tag := range recordingTags {
					if _, ok := cachedClient(x, tag, "1.alice"); ok {
						t.Fatalf("a restart would restore 1.alice on %s", tag)
					}
				}
			}

			service.removeErr = tc.removeErr
			err = x.UpdateUsers(ctx, []*common.User{recordingUser("1.alice")})
			if backend.IsRetryLater(err) != tc.retryLater {
				t.Fatalf("UpdateUsers err=%v", err)
			}
		})
	}
}

// A replacement add that cannot reach the core is retry-later too.
func TestGrantToUnreachableXrayIsRetryLater(t *testing.T) {
	x, service := newRecordingXray(t)
	ctx := syncContext(t)
	service.failAdds = 1 << 20
	service.addErr = status.Error(codes.Unavailable, "connection refused")
	err := x.SyncUser(ctx, recordingUser("1.alice", "vless"))
	if !backend.IsRetryLater(err) || backend.IsUserSyncError(err) {
		t.Fatalf("err=%v", err)
	}
}
