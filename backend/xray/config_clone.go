package xray

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/pasarguard/node/backend/xray/api"
	"github.com/pasarguard/node/common"
)

func cloneAccount(account api.Account) api.Account {
	switch a := committedAccount(account).(type) {
	case *api.WireguardAccount:
		peer := *a
		peer.AllowedIPs = slices.Clone(a.AllowedIPs)
		if uncertain, ok := account.(uncertainPeer); ok {
			uncertain.WireguardAccount = &peer
			return uncertain
		}
		return &peer
	case *api.VmessAccount:
		copy := *a
		return &copy
	case *api.VlessAccount:
		copy := *a
		return &copy
	case *api.TrojanAccount:
		copy := *a
		return &copy
	case *api.ShadowsocksTcpAccount:
		copy := *a
		return &copy
	case *api.ShadowsocksAccount:
		copy := *a
		return &copy
	case *api.HysteriaAccount:
		copy := *a
		return &copy
	case *api.MasqueAccount:
		copy := *a
		return &copy
	default:
		return account
	}
}

func cloneClients(clients map[string]api.Account) map[string]api.Account {
	if clients == nil {
		return make(map[string]api.Account)
	}

	out := make(map[string]api.Account, len(clients))
	for email, account := range clients {
		out[email] = cloneAccount(account)
	}
	return out
}

func (c *Config) Clone() (*Config, error) {
	return c.clone(false)
}

// A full sync replaces every managed client map. Keep excluded inbounds
// intact and leave the live configuration untouched for rollback.
func (c *Config) cloneForSync(users []*common.User) (*Config, error) {
	candidate, err := c.clone(true)
	if err != nil {
		return nil, err
	}
	candidate.syncUsers(users)
	return candidate, nil
}

func (c *Config) clone(replaceUsers bool) (*Config, error) {
	if c == nil {
		return nil, fmt.Errorf("xray config is nil")
	}

	data, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("marshal xray config clone: %w", err)
	}

	var cloned Config
	if err := json.Unmarshal(data, &cloned); err != nil {
		return nil, fmt.Errorf("unmarshal xray config clone: %w", err)
	}

	// JSON preserves slice order, including untagged inbounds.
	for idx, inbound := range cloned.InboundConfigs {
		if inbound == nil {
			continue
		}
		original := c.InboundConfigs[idx]
		original.mu.RLock()
		inbound.exclude = original.exclude
		if !replaceUsers || original.exclude {
			inbound.clients = cloneClients(original.clients)
		}
		original.mu.RUnlock()
	}

	return &cloned, nil
}
