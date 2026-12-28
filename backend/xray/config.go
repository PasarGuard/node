package xray

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/pasarguard/node/backend/xray/api"
	"github.com/pasarguard/node/common"
	nodeLogger "github.com/pasarguard/node/logger"

	"github.com/xtls/xray-core/infra/conf"
)

type Protocol string

const (
	Vmess       = "vmess"
	Vless       = "vless"
	Trojan      = "trojan"
	Shadowsocks = "shadowsocks"
	Hysteria    = "hysteria"
	Masque      = "masque"
	Wireguard   = "wireguard"
)

type Config struct {
	LogConfig        *conf.LogConfig    `json:"log"`
	RouterConfig     *conf.RouterConfig `json:"routing"`
	DNSConfig        map[string]any     `json:"dns"`
	InboundConfigs   []*Inbound         `json:"inbounds"`
	OutboundConfigs  any                `json:"outbounds"`
	Policy           *conf.PolicyConfig `json:"policy"`
	API              *conf.APIConfig    `json:"api"`
	Metrics          map[string]any     `json:"metrics,omitempty"`
	Stats            Stats              `json:"stats"`
	Reverse          map[string]any     `json:"reverse,omitempty"`
	FakeDNS          map[string]any     `json:"fakeDns,omitempty"`
	Observatory      map[string]any     `json:"observatory,omitempty"`
	BurstObservatory map[string]any     `json:"burstObservatory,omitempty"`
}

type Inbound struct {
	Tag            string         `json:"tag"`
	Listen         string         `json:"listen,omitempty"`
	Port           any            `json:"port,omitempty"`
	Protocol       string         `json:"protocol"`
	Settings       map[string]any `json:"settings"`
	StreamSettings map[string]any `json:"streamSettings,omitempty"`
	Sniffing       any            `json:"sniffing,omitempty"`
	Allocation     map[string]any `json:"allocate,omitempty"`
	mu             sync.RWMutex
	exclude        bool
	clients        map[string]api.Account // Runtime-only map: email -> account (never serialized)
}

func (c *Config) syncUsers(users []*common.User) {
	// Build replacement maps privately, publishing each one under its inbound
	// lock. Never mutate the accounts visible to concurrent serialization.
	type target struct {
		inbound *Inbound
		clients map[string]api.Account
		count   int
		last    int
	}
	byTag := make(map[string][]*target, len(c.InboundConfigs))
	for _, inbound := range c.InboundConfigs {
		if !inbound.exclude {
			byTag[inbound.Tag] = append(byTag[inbound.Tag], &target{inbound: inbound})
		}
	}
	// Repeated tags count once per user. Do not retain assignment slices.
	for index, user := range users {
		for _, tag := range user.GetInbounds() {
			for _, t := range byTag[tag] {
				if t.last != index+1 {
					t.count++
					t.last = index + 1
				}
			}
		}
	}
	for _, targets := range byTag {
		for _, t := range targets {
			t.clients = make(map[string]api.Account, t.count)
			t.last = 0
		}
	}
	for index, user := range users {
		var settings api.ProxySettings
		for _, tag := range user.GetInbounds() {
			for _, t := range byTag[tag] {
				if t.last == index+1 {
					continue
				}
				t.last = index + 1
				if err := prepareAccount(user, t.inbound.Protocol, &settings); err != nil {
					log.Println("error for user", user.GetEmail(), ":", err)
					continue
				}
				if account, ok := inboundAccount(t.inbound, settings); ok {
					t.clients[user.GetEmail()] = account
				}
			}
		}
	}
	for _, targets := range byTag {
		for _, t := range targets {
			t.inbound.mu.Lock()
			t.inbound.clients = t.clients
			t.inbound.mu.Unlock()
		}
	}
}

type inboundUpdate struct {
	errors         []error
	assignedAt     int // 1-based user index, zero means unassigned
	accounts       []api.Account
	removeEmailSet map[string]struct{}
}

// canHoldUsers reports whether this inbound may hold users the node manages.
// It lists the Xray inbound protocols that never take users from the node
// (dokodemo-door and its alias tunnel, which the node's own API_INBOUND uses,
// socks and mixed, http, tun): removing a user from them is a wasted Xray API
// call. Every other protocol counts as holding users, so a protocol added to
// isActiveInbound, syncUsers, updateUsers and the ToBytes switch gets its
// removals without a change here; one the node does not manage yet only costs
// a remove call that fails. Xray matches protocol names case-insensitively.
func (i *Inbound) canHoldUsers() bool {
	switch strings.ToLower(i.Protocol) {
	case "dokodemo-door", "tunnel", "socks", "mixed", "http", "tun":
		return false
	}
	return true
}

func (c *Config) buildInboundUpdates(users []*common.User) (map[string]*Inbound, map[string]*inboundUpdate) {
	inboundByTag := make(map[string]*Inbound)
	for _, inbound := range c.InboundConfigs {
		if inbound.exclude || !inbound.canHoldUsers() {
			continue
		}
		inboundByTag[inbound.Tag] = inbound
	}

	type target struct {
		inbound *Inbound
		update  *inboundUpdate
	}
	targets := make([]target, 0, len(inboundByTag))
	updates := make(map[string]*inboundUpdate, len(inboundByTag))
	for tag, inbound := range inboundByTag {
		updates[tag] = &inboundUpdate{
			removeEmailSet: make(map[string]struct{}),
		}
		targets = append(targets, target{inbound, updates[tag]})
	}

	// Resolve duplicates before splitting grants and revocations. Preserve
	// the input order of the final updates without modifying the request.
	last := make(map[string]int, len(users))
	for index, user := range users {
		last[user.GetEmail()] = index
	}
	for index, user := range users {
		if last[user.GetEmail()] != index {
			continue
		}
		var settings api.ProxySettings
		for _, tag := range user.GetInbounds() {
			if update := updates[tag]; update != nil {
				update.assignedAt = index + 1
			}
		}
		userEmail := user.GetEmail()

		for _, target := range targets {
			inbound, update := target.inbound, target.update
			var account api.Account
			var isActive bool
			if update.assignedAt == index+1 {
				if err := prepareAccount(user, inbound.Protocol, &settings); err != nil {
					update.errors = append(update.errors, fmt.Errorf("user %s on inbound %s: %w", userEmail, inbound.Tag, err))
					continue
				}
				account, isActive = inboundAccount(inbound, settings)
			}
			if isActive {
				update.accounts = append(update.accounts, account)
			} else {
				update.removeEmailSet[userEmail] = struct{}{}
			}
		}
	}

	return inboundByTag, updates
}

func (c *Config) updateUsers(users []*common.User) (bool, error) {
	var hasUpdates bool
	inboundByTag, updates := c.buildInboundUpdates(users)
	var validationErr error
	for tag, inbound := range inboundByTag {
		update := updates[tag]
		if validationErr == nil && len(update.errors) > 0 {
			validationErr = update.errors[0]
		}
		// An omitted restart entry does not prove that the live removal succeeded.
		hasUpdates = hasUpdates || len(update.accounts) > 0 || len(update.removeEmailSet) > 0
		removeEmails := make([]string, 0, len(update.removeEmailSet))
		for email := range update.removeEmailSet {
			removeEmails = append(removeEmails, email)
		}
		inbound.updateUsers(update.accounts, removeEmails)
	}
	return hasUpdates, validationErr
}

func (i *Inbound) updateUser(account api.Account) {
	i.mu.Lock()
	defer i.mu.Unlock()

	if i.clients == nil {
		i.clients = make(map[string]api.Account)
	}

	email := account.GetEmail()
	switch a := account.(type) {
	case *api.VmessAccount:
		i.clients[email] = a

	case *api.VlessAccount:
		i.clients[email] = a

	case *api.TrojanAccount:
		i.clients[email] = a

	case *api.ShadowsocksTcpAccount:
		i.clients[email] = a

	case *api.ShadowsocksAccount:
		method, ok := i.Settings["method"].(string)
		if ok {
			na := checkShadowsocks2022(method, *a)
			i.clients[email] = &na
		} else {
			i.clients[email] = a
		}

	case *api.HysteriaAccount:
		i.clients[email] = a

	case *api.MasqueAccount:
		i.clients[email] = a

	case *api.WireguardAccount:
		i.clients[email] = a
	}
}

func (i *Inbound) updateUsers(accounts []api.Account, removeEmails []string) {
	i.mu.Lock()
	defer i.mu.Unlock()

	if i.clients == nil {
		i.clients = make(map[string]api.Account)
	}

	switch i.Protocol {
	case Vmess:
		for _, account := range accounts {
			if a, ok := account.(*api.VmessAccount); ok {
				i.clients[account.GetEmail()] = a
			}
		}

	case Vless:
		for _, account := range accounts {
			if a, ok := account.(*api.VlessAccount); ok {
				i.clients[account.GetEmail()] = a
			}
		}

	case Trojan:
		for _, account := range accounts {
			if a, ok := account.(*api.TrojanAccount); ok {
				i.clients[account.GetEmail()] = a
			}
		}

	case Shadowsocks:
		method, methodOk := i.Settings["method"].(string)
		if methodOk && strings.HasPrefix(method, "2022-blake3") {
			for _, account := range accounts {
				if a, ok := account.(*api.ShadowsocksAccount); ok {
					newAccount := checkShadowsocks2022(method, *a)
					i.clients[account.GetEmail()] = &newAccount
				}
			}
		} else {
			for _, account := range accounts {
				if a, ok := account.(*api.ShadowsocksTcpAccount); ok {
					i.clients[account.GetEmail()] = a
				}
			}
		}

	case Hysteria:
		for _, account := range accounts {
			if a, ok := account.(*api.HysteriaAccount); ok {
				i.clients[account.GetEmail()] = a
			}
		}

	case Masque:
		for _, account := range accounts {
			if a, ok := account.(*api.MasqueAccount); ok {
				i.clients[account.GetEmail()] = a
			}
		}

	case Wireguard:
		for _, account := range accounts {
			if a, ok := account.(*api.WireguardAccount); ok {
				i.clients[account.GetEmail()] = a
			}
		}
	}

	for _, email := range removeEmails {
		delete(i.clients, email)
	}
}

// An ambiguous update needs a live retry even when the requested policy
// matches the safe restart policy. Incomparable policies have no safe choice.
type uncertainPeer struct {
	*api.WireguardAccount
	excludeFromRestart bool
}

func committedAccount(account api.Account) api.Account {
	if peer, ok := account.(uncertainPeer); ok {
		return peer.WireguardAccount
	}
	return account
}

func (i *Inbound) markUncertain(next *api.WireguardAccount) {
	i.mu.Lock()
	defer i.mu.Unlock()
	current := i.clients[next.GetEmail()]
	previous, _ := committedAccount(current).(*api.WireguardAccount)
	uncertain, _ := current.(uncertainPeer)
	// Either policy could be live. Only restart with a policy covered by
	// both, including any restrictions from earlier lost replies.
	switch {
	case uncertain.excludeFromRestart:
		return
	case narrowsPeer(previous, next):
		uncertain.WireguardAccount = next
	case narrowsPeer(next, previous):
		uncertain.WireguardAccount = previous
	default:
		uncertain.WireguardAccount = previous
		uncertain.excludeFromRestart = true
	}
	i.clients[next.GetEmail()] = uncertain
}

func (i *Inbound) hasAccount(account api.Account) bool {
	i.mu.RLock()
	defer i.mu.RUnlock()

	return i.hasAccountLocked(account)
}

func (i *Inbound) hasAccountLocked(account api.Account) bool {
	current, ok := i.clients[account.GetEmail()]
	_, uncertain := current.(uncertainPeer)
	return ok && !uncertain && reflect.DeepEqual(current, account)
}

func (i *Inbound) changedAccounts(accounts []api.Account) []api.Account {
	i.mu.RLock()
	defer i.mu.RUnlock()

	var changed []api.Account
	for idx, account := range accounts {
		if !i.hasAccountLocked(account) {
			if changed == nil {
				changed = make([]api.Account, 0, len(accounts)-idx)
			}
			changed = append(changed, account)
		}
	}
	return changed
}

func (i *Inbound) removeUser(email string) {
	i.mu.Lock()
	defer i.mu.Unlock()

	delete(i.clients, email)
}

type Stats struct{}

// shadowsocks2022PlaceholderKey is random per process and never leaves it.
var shadowsocks2022PlaceholderKey = func() string {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return base64.StdEncoding.EncodeToString(key)
}()

// shadowsocks2022Placeholder returns a client for a Shadowsocks 2022 inbound without
// users. Xray builds such an inbound as a single-user server, which accepts the bare
// server key (part of every Shadowsocks 2022 link) and rejects every later AddUser.
// A client whose key nobody holds keeps the inbound multi-user. Xray has no multi-user
// mode for chacha20, so there is no placeholder for it.
func shadowsocks2022Placeholder(inbound *Inbound) *api.ShadowsocksAccount {
	method, _ := inbound.Settings["method"].(string)
	if inbound.Protocol != Shadowsocks || !strings.HasPrefix(method, "2022-blake3-aes") {
		return nil
	}
	return &api.ShadowsocksAccount{
		BaseAccount: api.BaseAccount{Email: "pasarguard-placeholder"},
		Password:    common.EnsureBase64Password(shadowsocks2022PlaceholderKey, method),
	}
}

func snapshotInboundForSerialization(inbound *Inbound) *Inbound {
	inbound.mu.RLock()
	defer inbound.mu.RUnlock()

	snap := &Inbound{
		Tag:            inbound.Tag,
		Listen:         inbound.Listen,
		Port:           inbound.Port,
		Protocol:       inbound.Protocol,
		StreamSettings: inbound.StreamSettings,
		Sniffing:       inbound.Sniffing,
		Allocation:     inbound.Allocation,
		exclude:        inbound.exclude,
	}

	// Shallow copy: values share references with the original map. This is safe
	// because Settings values are primitives or read-only config data (strings,
	// ints, nested map[string]any from JSON unmarshal). If the data model ever
	// adds mutable nested types (e.g., pointers to structs that get mutated),
	// this loop must switch to a deep copy.
	snap.Settings = make(map[string]any, len(inbound.Settings)+1)
	for k, v := range inbound.Settings {
		snap.Settings[k] = v
	}

	// Excluded inbounds are managed by hand: serialize their settings unchanged.
	if inbound.exclude {
		return snap
	}

	if len(inbound.clients) == 0 {
		if inbound.Protocol == Wireguard {
			snap.Settings["peers"] = []any{}
		} else if placeholder := shadowsocks2022Placeholder(inbound); placeholder != nil {
			snap.Settings["clients"] = []*api.ShadowsocksAccount{placeholder}
		} else {
			snap.Settings["clients"] = []any{}
		}
		return snap
	}

	switch inbound.Protocol {
	case Vmess:
		clients := make([]*api.VmessAccount, 0, len(inbound.clients))
		for _, account := range inbound.clients {
			if a, ok := account.(*api.VmessAccount); ok {
				clients = append(clients, a)
			}
		}
		snap.Settings["clients"] = clients

	case Vless:
		clients := make([]*api.VlessAccount, 0, len(inbound.clients))
		for _, account := range inbound.clients {
			if a, ok := account.(*api.VlessAccount); ok {
				clients = append(clients, a)
			}
		}
		snap.Settings["clients"] = clients

	case Trojan:
		clients := make([]*api.TrojanAccount, 0, len(inbound.clients))
		for _, account := range inbound.clients {
			if a, ok := account.(*api.TrojanAccount); ok {
				clients = append(clients, a)
			}
		}
		snap.Settings["clients"] = clients

	case Shadowsocks:
		method, methodOk := inbound.Settings["method"].(string)
		if methodOk && strings.HasPrefix(method, "2022-blake3") {
			clients := make([]*api.ShadowsocksAccount, 0, len(inbound.clients))
			for _, account := range inbound.clients {
				if a, ok := account.(*api.ShadowsocksAccount); ok {
					clients = append(clients, a)
				}
			}
			snap.Settings["clients"] = clients
		} else {
			clients := make([]*api.ShadowsocksTcpAccount, 0, len(inbound.clients))
			for _, account := range inbound.clients {
				if a, ok := account.(*api.ShadowsocksTcpAccount); ok {
					clients = append(clients, a)
				}
			}
			snap.Settings["clients"] = clients
		}

	case Hysteria:
		clients := make([]*api.HysteriaAccount, 0, len(inbound.clients))
		for _, account := range inbound.clients {
			if a, ok := account.(*api.HysteriaAccount); ok {
				clients = append(clients, a)
			}
		}
		snap.Settings["clients"] = clients

	case Masque:
		clients := make([]*api.MasqueAccount, 0, len(inbound.clients))
		for _, account := range inbound.clients {
			if a, ok := account.(*api.MasqueAccount); ok {
				clients = append(clients, a)
			}
		}
		snap.Settings["clients"] = clients

	case Wireguard:
		peers := make([]*api.WireguardAccount, 0, len(inbound.clients))
		for _, account := range inbound.clients {
			if account == nil { // Pending removal, retained only for live retries.
				continue
			}
			if peer, ok := account.(uncertainPeer); ok && peer.excludeFromRestart {
				continue
			}
			if a, ok := committedAccount(account).(*api.WireguardAccount); ok {
				peers = append(peers, a)
			}
		}
		snap.Settings["peers"] = peers
	}

	return snap
}

// ToBytes returns the config as the JSON Xray reads on start. It does not modify c.
func (c *Config) ToBytes() ([]byte, error) {
	snapInbounds := make([]*Inbound, len(c.InboundConfigs))
	for idx, inbound := range c.InboundConfigs {
		snapInbounds[idx] = snapshotInboundForSerialization(inbound)
	}

	snapConfig := *c
	snapConfig.InboundConfigs = snapInbounds

	if c.LogConfig != nil {
		snapLog := *c.LogConfig
		// The node reads Xray's stdout and writes the log files itself, so Xray gets no file
		// paths. "none" is not a path: Xray uses it to turn that log off, so pass it through.
		if snapLog.AccessLog != nodeLogger.DisabledLog {
			snapLog.AccessLog = ""
		}
		if snapLog.ErrorLog != nodeLogger.DisabledLog {
			snapLog.ErrorLog = ""
		}
		snapConfig.LogConfig = &snapLog
	}

	b, err := json.Marshal(&snapConfig)

	if err != nil {
		return nil, err
	}
	return b, nil
}

func filterRules(rules []json.RawMessage, apiTag string) ([]json.RawMessage, error) {
	if rules == nil {
		rules = []json.RawMessage{}
	}

	filtered := make([]json.RawMessage, 0, len(rules))
	for _, raw := range rules {
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, fmt.Errorf("invalid JSON in rule: %w", err)
		}

		// Check if outboundTag exists and matches apiTag
		if outboundTagValue, ok := obj["outboundTag"].(string); ok && outboundTagValue == apiTag {
			continue
		}
		if ruleTagValue, ok := obj["ruleTag"].(string); ok && ruleTagValue == malformedDomainGuardRuleTag {
			continue
		}

		filtered = append(filtered, raw)
	}

	return filtered, nil
}

var privateCIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
}

func replaceGeoIPPrivate(values any) (any, bool) {
	list, ok := values.([]any)
	if !ok {
		return values, false
	}

	updated := make([]any, 0, len(list)+len(privateCIDRs))
	changed := false
	for _, entry := range list {
		s, strOK := entry.(string)
		if strOK && strings.EqualFold(s, "geoip:private") {
			for _, cidr := range privateCIDRs {
				updated = append(updated, cidr)
			}
			changed = true
			continue
		}
		updated = append(updated, entry)
	}

	if !changed {
		return values, false
	}

	return updated, true
}

func normalizeGeoIPPrivateRules(rules []json.RawMessage) ([]json.RawMessage, error) {
	if rules == nil {
		return []json.RawMessage{}, nil
	}

	normalized := make([]json.RawMessage, 0, len(rules))
	for _, raw := range rules {
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, fmt.Errorf("invalid JSON in rule: %w", err)
		}

		ruleChanged := false
		if ip, ok := obj["ip"]; ok {
			newIP, changed := replaceGeoIPPrivate(ip)
			if changed {
				obj["ip"] = newIP
				ruleChanged = true
			}
		}

		if source, ok := obj["source"]; ok {
			newSource, changed := replaceGeoIPPrivate(source)
			if changed {
				obj["source"] = newSource
				ruleChanged = true
			}
		}

		if !ruleChanged {
			normalized = append(normalized, raw)
			continue
		}

		rawBytes, err := json.Marshal(obj)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal normalized rule: %w", err)
		}
		normalized = append(normalized, json.RawMessage(rawBytes))
	}

	return normalized, nil
}

// canonicalAPIServices maps a lowercased service name to its canonical form.
// ponytail: mirrors the switch in xray-core infra/conf/api.go APIConfig.Build().
// Ceiling: this set must be synced by hand against xray-core on upgrade —
// nothing detects drift automatically. TestSanitizeAPIServices pins the
// expected names, so a hand-edit to this map breaks the test and forces the
// expectations to be updated deliberately.
var canonicalAPIServices = map[string]string{
	"reflectionservice":  "ReflectionService",
	"handlerservice":     "HandlerService",
	"loggerservice":      "LoggerService",
	"statsservice":       "StatsService",
	"observatoryservice": "ObservatoryService",
	"routingservice":     "RoutingService",
}

// requiredAPIServices are always present — the node's own gRPC clients depend on
// HandlerService (users/inbounds) and StatsService (traffic); LoggerService
// preserves current behavior; RoutingService lets a core config edit replace
// the routing rules of the running xray without a restart.
var requiredAPIServices = []string{"HandlerService", "LoggerService", "StatsService", "RoutingService"}

// sanitizeAPIServices returns the required API services plus any valid
// user-provided extras (canonicalized, deduped case-insensitively, sorted).
// Unknown service names are dropped with a logged warning rather than failing
// the backend, matching the rest of ApplyAPI's defensive normalization.
func sanitizeAPIServices(userProvided []string) []string {
	seen := make(map[string]struct{}, len(requiredAPIServices)+len(userProvided))
	result := make([]string, 0, len(requiredAPIServices)+len(userProvided))

	for _, s := range requiredAPIServices {
		key := strings.ToLower(s)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, s)
	}

	extras := make([]string, 0, len(userProvided))
	for _, s := range userProvided {
		key := strings.ToLower(strings.TrimSpace(s))
		if key == "" {
			continue
		}
		canonical, ok := canonicalAPIServices[key]
		if !ok {
			log.Printf("xray config: dropping unknown API service %q", s)
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		extras = append(extras, canonical)
	}

	sort.Strings(extras)
	return append(result, extras...)
}

const (
	defaultObservatoryProbeURL      = "https://www.google.com/generate_204"
	defaultObservatoryProbeInterval = "10s"
)

// defaultObservatory builds an observatory app that probes every eligible
// outbound (a tag whose protocol is not in observatoryExcludedProtocols). It is
// injected only when ObservatoryService is enabled but the operator configured
// no observatory/burstObservatory — without the observatory feature xray-core
// fails dependency resolution and the core exits. With no eligible outbounds it
// still returns a valid object so the dependency resolves.
func (c *Config) defaultObservatory() map[string]any {
	protocolByTag := c.outboundProtocolByTag()
	tags := make([]string, 0, len(protocolByTag))
	for tag, protocol := range protocolByTag {
		if _, excluded := observatoryExcludedProtocols[protocol]; excluded {
			continue
		}
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	return map[string]any{
		"subjectSelector": tags,
		"probeURL":        defaultObservatoryProbeURL,
		"probeInterval":   defaultObservatoryProbeInterval,
	}
}

func apiRuleSources() []string {
	seen := map[string]struct{}{
		"127.0.0.1": {},
		"::1":       {},
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{"127.0.0.1", "::1"}
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			default:
				continue
			}

			if ip == nil || ip.IsUnspecified() {
				continue
			}

			seen[ip.String()] = struct{}{}
		}
	}

	sources := make([]string, 0, len(seen))
	for source := range seen {
		sources = append(sources, source)
	}
	sort.Strings(sources)

	return sources
}

func loopbackListenAddress(port int) string {
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	return addr.String()
}

// blocksEverything reports whether an outbound is the replacement of blackhole since Xray v26.12.22:
// freedom whose first firewall rule blocks without conditions.
func blocksEverything(outbound map[string]any) bool {
	switch protocol, _ := outbound["protocol"].(string); strings.ToLower(strings.TrimSpace(protocol)) {
	case "freedom", "direct":
	default:
		return false
	}
	settings, _ := outbound["settings"].(map[string]any)
	rules, _ := settings["firewall"].([]any)
	if len(rules) == 0 {
		return false
	}
	rule, _ := rules[0].(map[string]any)
	action, _ := rule["action"].(string)
	return strings.EqualFold(action, "block") && rule["network"] == nil && rule["port"] == nil && rule["ip"] == nil
}

func (c *Config) outboundProtocolByTag() map[string]string {
	rawOutbounds, ok := c.OutboundConfigs.([]any)
	if !ok {
		return nil
	}

	out := make(map[string]string, len(rawOutbounds))
	for _, outbound := range rawOutbounds {
		obj, ok := outbound.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := obj["tag"].(string)
		protocol, _ := obj["protocol"].(string)
		tag = strings.TrimSpace(tag)
		protocol = strings.TrimSpace(protocol)
		if tag == "" || protocol == "" {
			continue
		}
		if blocksEverything(obj) {
			protocol = "blackhole"
		}
		out[tag] = protocol
	}

	return out
}

const malformedDomainGuardRuleTag = "PG_NODE_MALFORMED_DOMAIN_GUARD"

func (c *Config) blackholeOutboundTag() string {
	protocolByTag := c.outboundProtocolByTag()
	if len(protocolByTag) == 0 {
		return ""
	}

	tags := make([]string, 0, len(protocolByTag))
	for tag := range protocolByTag {
		tags = append(tags, tag)
	}
	sort.Strings(tags)

	for _, tag := range tags {
		if strings.EqualFold(protocolByTag[tag], "blackhole") {
			return tag
		}
	}

	return ""
}

func malformedDomainGuardRule(outboundTag string) (json.RawMessage, error) {
	rule := map[string]any{
		"domain": []string{
			"regexp:^.{254,}$",
			"regexp:(^|\\.)[^.]{64,}(\\.|$)",
		},
		"outboundTag": outboundTag,
		"ruleTag":     malformedDomainGuardRuleTag,
		"type":        "field",
	}

	rawBytes, err := json.Marshal(rule)
	if err != nil {
		return nil, err
	}

	return json.RawMessage(rawBytes), nil
}

var observatoryExcludedProtocols = map[string]struct{}{
	"blackhole": {},
	"dns":       {},
	"loopback":  {},
}

func (c *Config) sanitizeObservatorySelectors() {
	protocolByTag := c.outboundProtocolByTag()
	if len(protocolByTag) == 0 {
		return
	}

	sanitize := func(section map[string]any) {
		if section == nil {
			return
		}
		raw, ok := section["subjectSelector"]
		if !ok {
			return
		}
		values, ok := raw.([]any)
		if !ok {
			return
		}

		filtered := make([]any, 0, len(values))
		for _, value := range values {
			tag, ok := value.(string)
			if !ok {
				continue
			}
			protocol, hasProtocol := protocolByTag[strings.TrimSpace(tag)]
			if hasProtocol {
				if _, excluded := observatoryExcludedProtocols[protocol]; excluded {
					continue
				}
			}
			filtered = append(filtered, tag)
		}
		section["subjectSelector"] = filtered
	}

	sanitize(c.Observatory)
	sanitize(c.BurstObservatory)
}

func (c *Config) ApplyAPI(apiPort, metricPort int) (err error) {
	c.InboundConfigs = slices.DeleteFunc(c.InboundConfigs, func(inbound *Inbound) bool {
		return inbound.Tag == "API_INBOUND"
	})

	apiTag := "API"

	var userServices []string
	if c.API != nil {
		userServices = c.API.Services
	}

	services := sanitizeAPIServices(userServices)
	c.API = &conf.APIConfig{
		Services: services,
		Tag:      apiTag,
		// Listen intentionally left empty: the node exposes the API only via the
		// loopback, source-restricted API_INBOUND below. Honoring a user listen
		// would open a second, unguarded gRPC entry point.
	}

	// ObservatoryService has a hard dependency on the observatory feature; enabling
	// it without an observatory/burstObservatory app makes xray exit on startup.
	// Inject a functional default so the toggle is crash-free and immediately useful.
	if slices.Contains(services, "ObservatoryService") &&
		c.Observatory == nil && c.BurstObservatory == nil {
		c.Observatory = c.defaultObservatory()
	}

	c.Metrics = map[string]any{
		"tag":    "metric",
		"listen": loopbackListenAddress(metricPort),
	}
	c.sanitizeObservatorySelectors()

	if c.RouterConfig == nil {
		c.RouterConfig = &conf.RouterConfig{}
	}

	rules := c.RouterConfig.RuleList
	rules, err = normalizeGeoIPPrivateRules(rules)
	if err != nil {
		return err
	}
	c.RouterConfig.RuleList, err = filterRules(rules, apiTag)
	if err != nil {
		return err
	}

	c.checkPolicy()

	inbound := &Inbound{
		Listen:   "127.0.0.1",
		Port:     apiPort,
		Protocol: "dokodemo-door",
		Settings: map[string]any{"address": "127.0.0.1"},
		Tag:      "API_INBOUND",
		clients:  make(map[string]api.Account),
	}

	c.InboundConfigs = append([]*Inbound{inbound}, c.InboundConfigs...)

	rule := map[string]any{
		"inboundTag":  []string{"API_INBOUND"},
		"source":      apiRuleSources(),
		"outboundTag": "API",
		"type":        "field",
	}

	rawBytes, err := json.Marshal(rule)
	if err != nil {
		return err
	}

	newRaw := json.RawMessage(rawBytes)

	prependRules := []json.RawMessage{newRaw}
	if blockTag := c.blackholeOutboundTag(); blockTag != "" {
		guardRaw, err := malformedDomainGuardRule(blockTag)
		if err != nil {
			return err
		}
		prependRules = append(prependRules, guardRaw)
	}

	c.RouterConfig.RuleList = append(prependRules, c.RouterConfig.RuleList...)

	return nil
}

func (c *Config) checkPolicy() {
	if c.Policy == nil {
		c.Policy = &conf.PolicyConfig{Levels: make(map[uint32]*conf.Policy)}
		c.Policy.Levels[0] = &conf.Policy{StatsUserUplink: true, StatsUserDownlink: true}
		// StatsUserOnline is not set, which will default to false
	} else {
		if c.Policy.Levels == nil {
			c.Policy.Levels = make(map[uint32]*conf.Policy)
		}

		zero, ok := c.Policy.Levels[0]
		if !ok {
			c.Policy.Levels[0] = &conf.Policy{StatsUserUplink: true, StatsUserDownlink: true}
		} else {
			zero.StatsUserDownlink = true
			zero.StatsUserUplink = true
			// Don't modify StatsUserOnline, respect the value that's already there
		}
	}

	if c.Policy.System == nil {
		c.Policy.System = &conf.SystemPolicy{
			StatsInboundDownlink:  false,
			StatsInboundUplink:    false,
			StatsOutboundDownlink: true,
			StatsOutboundUplink:   true,
		}
	} else {
		c.Policy.System.StatsOutboundDownlink = true
		c.Policy.System.StatsOutboundUplink = true
	}
}

func (c *Config) GetLogFiles() (accessFile, errorFile string) {
	if c.LogConfig == nil {
		c.LogConfig = &conf.LogConfig{
			LogLevel: "info",
		}
	}

	return c.LogConfig.AccessLog, c.LogConfig.ErrorLog
}

func NewConfig(config string, exclude []string) (*Config, error) {
	var xrayConfig Config
	err := json.Unmarshal([]byte(config), &xrayConfig)
	if err != nil {
		return nil, err
	}

	for index, i := range xrayConfig.InboundConfigs {
		if i == nil {
			return nil, fmt.Errorf("xray inbound %d is null", index)
		}
		excluded := slices.Contains(exclude, i.Tag)
		if !excluded && i.Protocol == Shadowsocks {
			method, ok := i.Settings["method"].(string)
			if value := i.Settings["method"]; value != nil && !ok {
				return nil, fmt.Errorf("inbound %q: Shadowsocks method must be a string", i.Tag)
			}
			if method != "" && !strings.HasPrefix(method, "2022-blake3") {
				if _, ok := api.CipherType_value[strings.ToLower(method)]; !ok {
					return nil, fmt.Errorf("inbound %q: unsupported Shadowsocks method %q", i.Tag, method)
				}
			}
		}
		if i.clients == nil {
			i.clients = make(map[string]api.Account)
		}
		if excluded {
			i.mu.Lock()
			i.exclude = true
			i.mu.Unlock()
		}
	}

	return &xrayConfig, nil
}
