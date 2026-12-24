package xray

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/config"
)

func parseOutbound(t *testing.T, raw string) map[string]any {
	t.Helper()
	var outbound map[string]any
	if err := json.Unmarshal([]byte(raw), &outbound); err != nil {
		t.Fatal(err)
	}
	return outbound
}

func TestDirectServerAddress(t *testing.T) {
	cases := []struct {
		name     string
		outbound string
		want     string
	}{
		{"flat settings", `{"protocol":"vless","settings":{"address":"a.example","port":443}}`, "a.example:443"},
		{"vnext", `{"protocol":"vmess","settings":{"vnext":[{"address":"b.example","port":8443}]},"streamSettings":{"network":"ws"}}`, "b.example:8443"},
		{"servers", `{"protocol":"Trojan","settings":{"servers":[{"address":"192.0.2.1","port":443}]},"streamSettings":{"network":"grpc"}}`, "192.0.2.1:443"},
		{"IPv6", `{"protocol":"shadowsocks","settings":{"address":"2001:db8::1","port":8388}}`, "[2001:db8::1]:8388"},
		{"XHTTP over TCP", `{"protocol":"vless","settings":{"address":"a.example","port":443},"streamSettings":{"network":"xhttp","tlsSettings":{"alpn":["h2","h3"]}}}`, "a.example:443"},
		{"XHTTP over QUIC", `{"protocol":"vless","settings":{"address":"a.example","port":443},"streamSettings":{"network":"xhttp","tlsSettings":{"alpn":["h3"]}}}`, ""},
		{"method wins over network", `{"protocol":"vless","settings":{"address":"a.example","port":443},"streamSettings":{"network":"tcp","method":"mkcp"}}`, ""},
		{"UDP protocol", `{"protocol":"wireguard","settings":{"peers":[{"endpoint":"a.example:51820"}]}}`, ""},
		{"no server", `{"protocol":"freedom"}`, ""},
		{"no port", `{"protocol":"vless","settings":{"address":"a.example"}}`, ""},
		{"through another outbound", `{"protocol":"vless","settings":{"address":"a.example","port":443},"streamSettings":{"sockopt":{"dialerProxy":"front"}}}`, ""},
		{"through another interface", `{"protocol":"vless","settings":{"address":"a.example","port":443},"streamSettings":{"sockopt":{"interface":"wg0"}}}`, ""},
		{"empty sockopt", `{"protocol":"vless","settings":{"address":"a.example","port":443},"streamSettings":{"sockopt":{"interface":"","mark":0,"dialerProxy":""}}}`, "a.example:443"},
		{"from another address", `{"protocol":"vless","settings":{"address":"a.example","port":443},"sendThrough":"192.0.2.9"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := directServerAddress(parseOutbound(t, tc.outbound)); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// The temporary core loads only what the tested outbounds need, so an unrelated outbound
// cannot break a test or open connections of its own.
func TestTestCoreConfig(t *testing.T) {
	test, err := newOutboundTest(&common.OutboundTestRequest{
		Tags: []string{"exit"},
		Mode: testModeHTTP,
		Url:  "https://example.com",
		Outbounds: `[
			{"tag":"first","protocol":"freedom","sendThrough":"origin"},
			{"tag":"unrelated","protocol":"vless","settings":{"address":"a.example","port":443}},
			{"tag":"exit","protocol":"vless","settings":{"address":"b.example","port":443},"streamSettings":{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"sockopt":{"dialerProxy":"relay"}}}}}},
			{"tag":"relay","protocol":"wireguard","settings":{"secretKey":"k"},"proxySettings":{"tag":"tunnel"}},
			{"tag":"tunnel","protocol":"vless","settings":{"address":"c.example","port":443,"reverse":{"tag":"r"}}}
		]`,
		Dns: `{"servers":["1.1.1.1"]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := test.coreConfig([]*outboundProbe{{index: 2, result: &common.OutboundTestResult{Tag: "exit"}}}, 1080, "secret")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		DNS       map[string]any   `json:"dns"`
		Outbounds []map[string]any `json:"outbounds"`
		Inbounds  []struct {
			Listen   string `json:"listen"`
			Settings struct {
				Auth string `json:"auth"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}

	var tags []any
	for _, outbound := range got.Outbounds {
		tags = append(tags, outbound["tag"])
	}
	if want := []any{"first", "exit", "relay", "tunnel"}; !slices.Equal(tags, want) {
		t.Fatalf("outbounds = %v, want %v", tags, want)
	}
	if _, found := got.Outbounds[0]["sendThrough"]; found {
		t.Error("sendThrough origin was kept, it would bind to the loopback address")
	}
	if object(got.Outbounds[2], "settings")["noKernelTun"] != true {
		t.Error("the WireGuard outbound may create a kernel interface")
	}
	if _, found := object(got.Outbounds[3], "settings")["reverse"]; found {
		t.Error("the reverse connection was kept")
	}
	if len(got.DNS) == 0 {
		t.Error("the dns section is missing")
	}
	if got.Inbounds[0].Listen != "127.0.0.1" || got.Inbounds[0].Settings.Auth != "password" {
		t.Errorf("the test proxy is open to others: %+v", got.Inbounds[0])
	}
}

// A second session for a WireGuard key takes over the tunnel, so an outbound that the running
// core uses must not be opened by a test, not even as the first hop of another outbound.
func TestTestOutboundsLeavesRunningTunnelsAlone(t *testing.T) {
	tunnel := func(tag, key string) string {
		return `{"tag":"` + tag + `","protocol":"wireguard","settings":{"secretKey":"` + key + `","peers":[{"publicKey":"server","endpoint":"127.0.0.1:1"}]}}`
	}
	x := &Xray{
		// No such binary: a test that starts a core fails with another message.
		cfg:    &config.Config{XrayExecutablePath: "/nonexistent/xray"},
		config: &Config{OutboundConfigs: []any{parseOutbound(t, tunnel("running", "key-1"))}},
	}
	response, err := x.TestOutbounds(context.Background(), &common.OutboundTestRequest{
		Outbounds: `[` + tunnel("renamed", "key-1") + `,` + tunnel("new", "key-2") + `,
			{"tag":"behind","protocol":"vless","settings":{"address":"a.example","port":443},"streamSettings":{"sockopt":{"dialerProxy":"renamed"}}}]`,
		Tags: []string{"renamed", "behind", "new"},
		Mode: testModeTCP,
		Url:  "https://example.com",
		Dns:  `{"servers":["1.1.1.1"]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{testModeBackground, testModeBackground, testModeHTTP} {
		if result := response.GetResults()[i]; result.GetMode() != want || result.GetSuccess() || result.GetError() == "" {
			t.Errorf("%s: %+v, want mode %s", result.GetTag(), result, want)
		}
	}
}

func TestParseExit(t *testing.T) {
	cases := []struct{ trace, ip, country string }{
		{"fl=1\nip=203.0.113.7\nts=1.2\nloc=DE\nwarp=off\n", "203.0.113.7", "DE"},
		{"ip=2001:db8::7\r\nloc=NL\r\n", "2001:db8::7", "NL"},
		{"<html>ip=nowhere\nloc=Germany</html>", "", ""},
	}
	for _, tc := range cases {
		if ip, country := parseExit(tc.trace); ip != tc.ip || country != tc.country {
			t.Errorf("parseExit(%q) = %q, %q, want %q, %q", tc.trace, ip, country, tc.ip, tc.country)
		}
	}
}

func TestTestOutboundsRejectsInvalidRequests(t *testing.T) {
	valid := func() *common.OutboundTestRequest {
		return &common.OutboundTestRequest{Outbounds: `[]`, Tags: []string{"a"}, Mode: testModeTCP, Url: "https://example.com"}
	}
	cases := map[string]func(*common.OutboundTestRequest){
		"no tags":         func(r *common.OutboundTestRequest) { r.Tags = nil },
		"too many tags":   func(r *common.OutboundTestRequest) { r.Tags = make([]string, maxTestedOutbounds+1) },
		"unknown mode":    func(r *common.OutboundTestRequest) { r.Mode = "ping" },
		"file URL":        func(r *common.OutboundTestRequest) { r.Url = "file:///etc/passwd" },
		"no URL":          func(r *common.OutboundTestRequest) { r.Url = "" },
		"broken JSON":     func(r *common.OutboundTestRequest) { r.Outbounds = `[{` },
		"broken dns JSON": func(r *common.OutboundTestRequest) { r.Dns = `[]` },
	}
	x := &Xray{cfg: &config.Config{}}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			request := valid()
			change(request)
			if _, err := x.TestOutbounds(context.Background(), request); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("err = %v, want InvalidArgument", err)
			}
		})
	}

	response, err := x.TestOutbounds(context.Background(), valid())
	if err != nil {
		t.Fatal(err)
	}
	if result := response.GetResults()[0]; result.GetSuccess() || result.GetError() == "" {
		t.Fatalf("an unknown tag gave %+v", result)
	}
}
