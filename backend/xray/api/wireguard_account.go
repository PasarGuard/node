package api

import (
	"context"
	"fmt"
	"net"

	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/wireguard"

	"github.com/pasarguard/node/common"
)

// WireguardAccount is an Xray UserManager WireGuard peer.
type WireguardAccount struct {
	BaseAccount
	PublicKey    string   `json:"publicKey"`
	PreSharedKey string   `json:"preSharedKey,omitempty"`
	AllowedIPs   []string `json:"allowedIPs"`
}

func (wa *WireguardAccount) Message() (*serial.TypedMessage, error) {
	return ToTypedMessage(&wireguard.PeerConfig{
		PublicKey:    wa.PublicKey,
		PreSharedKey: wa.PreSharedKey,
		AllowedIps:   wa.AllowedIPs,
	})
}

func NewWireguardAccount(user *common.User) (*WireguardAccount, error) {
	wg := user.GetProxies().GetWireguard()
	if wg == nil || wg.GetPublicKey() == "" {
		return nil, fmt.Errorf("wireguard public_key is required")
	}

	pubHex, err := WireguardKeyToHex(wg.GetPublicKey())
	if err != nil {
		return nil, fmt.Errorf("wireguard public_key: %w", err)
	}

	pskHex := ""
	if psk := wg.GetPreSharedKey(); psk != "" {
		pskHex, err = WireguardKeyToHex(psk)
		if err != nil {
			return nil, fmt.Errorf("wireguard pre_shared_key: %w", err)
		}
	}

	allowed := wg.GetPeerIps()
	if len(allowed) == 0 {
		return nil, fmt.Errorf("wireguard peer_ips is required")
	}
	for _, peerIP := range allowed {
		if _, _, err := net.ParseCIDR(peerIP); err != nil {
			return nil, fmt.Errorf("wireguard peer_ips %q: %w", peerIP, err)
		}
	}

	return &WireguardAccount{
		BaseAccount: BaseAccount{
			Email: user.GetEmail(),
			Level: 0,
		},
		PublicKey:    pubHex,
		PreSharedKey: pskHex,
		AllowedIPs:   allowed,
	}, nil
}

// LiveWireguardPeer returns nil unless Xray confirms this email's live peer.
func (x *XrayHandler) LiveWireguardPeer(ctx context.Context, tag, email string) *WireguardAccount {
	if email == "" {
		return nil
	}
	result, err := (*x.HandlerServiceClient).GetInboundUsers(ctx, &command.GetInboundUserRequest{Tag: tag, Email: email})
	users := result.GetUsers()
	if err != nil || len(users) != 1 || users[0].GetEmail() != email || users[0].GetAccount() == nil {
		return nil
	}
	message, err := users[0].GetAccount().GetInstance()
	peer, ok := message.(*wireguard.PeerConfig)
	if err != nil || !ok {
		return nil
	}
	return &WireguardAccount{PublicKey: peer.PublicKey, PreSharedKey: peer.PreSharedKey, AllowedIPs: peer.AllowedIps}
}
