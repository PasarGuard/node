package xray

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/pkg/netutil"
)

// var _ asserts at compile time that *Xray satisfies backend.OutboundTester.
var _ backend.OutboundTester = (*Xray)(nil)

const (
	testModeTCP  = "tcp"  // connect to the server of the outbound, nothing more
	testModeHTTP = "http" // a request over a connection that is already open
	testModeReal = "real" // the first request, including all it takes to open the connection
	// Only in results: no test ran, this is the last check of the running core's observatory.
	testModeBackground = "background"

	// All outbounds of a request are tested at once, so this also keeps a request short.
	maxTestedOutbounds   = 16
	defaultTestTimeout   = 10 * time.Second
	testCoreReadyTimeout = 10 * time.Second
	exitLookupTimeout    = 3 * time.Second
	maxTestBody          = 256 << 10
)

// exitLookupURL is a variable so that tests do not need the internet.
var exitLookupURL = "https://cloudflare.com/cdn-cgi/trace"

// outboundTest is one TestOutbounds call.
type outboundTest struct {
	executablePath string
	assetsPath     string
	outbounds      []map[string]any
	runningTunnels []string // of the running core, see wireguardTunnels
	dns            map[string]any
	mode           string
	url            string
	timeout        time.Duration
}

// outboundProbe is an outbound that is tested with a request through the temporary core.
type outboundProbe struct {
	index  int // position in outboundTest.outbounds
	result *common.OutboundTestResult
}

// testCore is a running temporary core.
type testCore struct {
	address  string
	password string
	cancel   context.CancelFunc
	done     chan struct{} // closed when the process has ended
	err      error         // why it ended, set before done is closed
}

// TestOutbounds tests outbounds that do not have to be part of the running config. Results are
// in the order of the requested tags, and an outbound that fails is a result, not an error.
func (x *Xray) TestOutbounds(ctx context.Context, request *common.OutboundTestRequest) (*common.OutboundTestResponse, error) {
	test, err := newOutboundTest(request)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	test.executablePath = x.cfg.XrayExecutablePath
	test.assetsPath = x.cfg.XrayAssetsPath
	test.runningTunnels = x.runningTunnels()
	if test.opensRunningTunnel(0) {
		test.dns = nil // DNS queries leave through the first outbound, so use the resolver of the system
	}

	var dials sync.WaitGroup
	var probes []*outboundProbe
	results := make([]*common.OutboundTestResult, 0, len(request.GetTags()))
	for _, tag := range request.GetTags() {
		result := &common.OutboundTestResult{Tag: tag, Mode: test.mode}
		results = append(results, result)

		index := test.indexOf(tag)
		if index < 0 {
			result.Error = "no outbound has this tag"
			continue
		}
		outbound := test.outbounds[index]
		protocol := outboundProtocol(outbound)
		if _, excluded := observatoryExcludedProtocols[protocol]; excluded {
			result.Error = fmt.Sprintf("a %s outbound does not connect to anything, so there is nothing to test", protocol)
			continue
		}
		if test.opensRunningTunnel(index) {
			x.useBackgroundResult(ctx, result)
			continue
		}
		if test.mode == testModeTCP {
			if address := directServerAddress(outbound); address != "" {
				dials.Go(func() { test.dial(ctx, address, result) })
				continue
			}
			result.Mode = testModeHTTP
		}
		if object(outbound, "settings")["reverse"] != nil {
			result.Error = "a reverse outbound only carries connections that come from its server, so only the TCP test works for it"
			continue
		}
		probes = append(probes, &outboundProbe{index: index, result: result})
	}

	if len(probes) > 0 {
		x.runOutboundProbes(ctx, test, probes)
	}
	dials.Wait()

	return &common.OutboundTestResponse{Results: results}, nil
}

func (x *Xray) runOutboundProbes(ctx context.Context, test *outboundTest, probes []*outboundProbe) {
	// Every run starts a core of its own, so one at a time keeps a small server usable.
	if !x.testMu.TryLock() {
		failProbes(probes, errors.New("another outbound test is running on this node, try again when it is done"))
		return
	}
	defer x.testMu.Unlock()

	test.run(ctx, probes)
}

// runningTunnels lists the WireGuard tunnels that the running core has.
func (x *Xray) runningTunnels() []string {
	x.mu.RLock()
	defer x.mu.RUnlock()
	if x.config == nil {
		return nil
	}
	var tunnels []string
	outbounds, _ := x.config.OutboundConfigs.([]any)
	for _, outbound := range outbounds {
		if outbound, ok := outbound.(map[string]any); ok {
			tunnels = append(tunnels, wireguardTunnels(outbound)...)
		}
	}
	return tunnels
}

// useBackgroundResult is for an outbound that cannot be tested without harming the running core.
func (x *Xray) useBackgroundResult(ctx context.Context, result *common.OutboundTestResult) {
	result.Mode = testModeBackground
	response, err := x.GetOutboundsLatency(ctx, &common.LatencyRequest{Name: result.GetTag()})
	if err != nil || len(response.GetLatencies()) == 0 {
		result.Error = "not tested, because a second session would stop the traffic of a running WireGuard tunnel " +
			"for about 15 seconds. Set up an observatory in the core to check this outbound in the background"
		return
	}
	latency := response.GetLatencies()[0]
	if !latency.GetAlive() {
		result.Error = "the last check by the observatory of the core failed"
		return
	}
	result.Success = true
	result.Delay = latency.GetDelay()
}

func newOutboundTest(request *common.OutboundTestRequest) (*outboundTest, error) {
	if count := len(request.GetTags()); count == 0 || count > maxTestedOutbounds {
		return nil, fmt.Errorf("a test takes 1 to %d outbounds, got %d", maxTestedOutbounds, count)
	}

	switch request.GetMode() {
	case testModeTCP, testModeHTTP, testModeReal:
	default:
		return nil, fmt.Errorf("unknown test mode %q", request.GetMode())
	}

	target, err := url.Parse(request.GetUrl())
	if err != nil || target.Host == "" || (target.Scheme != "http" && target.Scheme != "https") {
		return nil, errors.New("the test URL must start with http:// or https://")
	}

	test := &outboundTest{
		mode:    request.GetMode(),
		url:     request.GetUrl(),
		timeout: time.Duration(request.GetTimeout()) * time.Second,
	}
	if test.timeout == 0 {
		test.timeout = defaultTestTimeout
	}
	if err := json.Unmarshal([]byte(request.GetOutbounds()), &test.outbounds); err != nil {
		return nil, fmt.Errorf("invalid outbounds: %w", err)
	}
	if dns := request.GetDns(); dns != "" {
		if err := json.Unmarshal([]byte(dns), &test.dns); err != nil {
			return nil, fmt.Errorf("invalid dns: %w", err)
		}
	}
	return test, nil
}

func (t *outboundTest) indexOf(tag string) int {
	return slices.IndexFunc(t.outbounds, func(outbound map[string]any) bool {
		return outbound["tag"] == tag
	})
}

// need marks an outbound and all outbounds that it connects through.
func (t *outboundTest) need(needed []bool, index int) {
	if index < 0 || index >= len(needed) || needed[index] {
		return
	}
	needed[index] = true
	for _, tag := range dialerTags(t.outbounds[index]) {
		t.need(needed, t.indexOf(tag))
	}
}

// opensRunningTunnel reports whether a test of the outbound would open a WireGuard tunnel that the
// running core has too. A WireGuard server only answers the newest session of a key, so the test
// would stop the traffic of the running core until that renews its own session, after 15 seconds.
func (t *outboundTest) opensRunningTunnel(index int) bool {
	needed := make([]bool, len(t.outbounds))
	t.need(needed, index)
	for i, outbound := range t.outbounds {
		if needed[i] && slices.ContainsFunc(wireguardTunnels(outbound), func(tunnel string) bool {
			return slices.Contains(t.runningTunnels, tunnel)
		}) {
			return true
		}
	}
	return false
}

// dial measures how long it takes to connect to the server.
func (t *outboundTest) dial(ctx context.Context, address string, result *common.OutboundTestResult) {
	dialer := net.Dialer{Timeout: t.timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		result.Error = t.describe(err)
		return
	}
	result.Delay = milliseconds(time.Since(start))
	result.Success = true
	_ = conn.Close()
}

// run sends a request through every probe at once, using one temporary core.
func (t *outboundTest) run(ctx context.Context, probes []*outboundProbe) {
	core, err := t.startCore(ctx, probes)
	if err != nil && len(probes) > 1 {
		// One broken outbound keeps the whole core from starting, so go on without those.
		if probes = t.loadable(ctx, probes); len(probes) == 0 {
			return
		}
		core, err = t.startCore(ctx, probes)
	}
	if err != nil {
		failProbes(probes, err)
		return
	}
	defer core.stop()

	var requests sync.WaitGroup
	for i, probe := range probes {
		requests.Go(func() { t.request(ctx, core.proxyFor(i), probe.result) })
	}
	requests.Wait()

	select {
	case <-core.done:
		// It crashed, or a restart of the running core killed it.
		for _, probe := range probes {
			if !probe.result.GetSuccess() {
				probe.result.Error = core.err.Error()
			}
		}
	default:
	}
}

// loadable returns the probes whose outbounds the core accepts and fails the others with the
// core's own message. It halves the list until a broken outbound is alone.
func (t *outboundTest) loadable(ctx context.Context, probes []*outboundProbe) []*outboundProbe {
	err := t.checkConfig(ctx, probes)
	if err == nil {
		return probes
	}
	if len(probes) == 1 {
		failProbes(probes, err)
		return nil
	}
	half := len(probes) / 2
	return slices.Concat(t.loadable(ctx, probes[:half]), t.loadable(ctx, probes[half:]))
}

func (t *outboundTest) checkConfig(ctx context.Context, probes []*outboundProbe) error {
	config, err := t.coreConfig(probes, 0, "")
	if err != nil {
		return err
	}
	cmd, output := t.coreCommand(ctx, config, "run", "-test", "-c", "stdin:")
	if err := cmd.Run(); err != nil {
		return coreFailure(output.String(), err)
	}
	return nil
}

// startCore starts the temporary core and waits until its proxy answers. It does not use Core,
// whose Start kills every other xray process of the node.
func (t *outboundTest) startCore(ctx context.Context, probes []*outboundProbe) (*testCore, error) {
	port := netutil.FindFreePort()
	core := &testCore{
		address:  net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		password: rand.Text(),
		done:     make(chan struct{}),
	}
	config, err := t.coreConfig(probes, port, core.password)
	if err != nil {
		return nil, err
	}

	ctx, core.cancel = context.WithCancel(ctx)
	cmd, output := t.coreCommand(ctx, config, "run", "-c", "stdin:")
	if err := cmd.Start(); err != nil {
		core.cancel()
		return nil, err
	}
	go func() {
		err := cmd.Wait()
		if err == nil {
			err = errors.New("it was told to stop")
		}
		core.err = coreFailure(output.String(), err)
		close(core.done)
	}()

	deadline := time.After(testCoreReadyTimeout)
	for {
		if conn, err := net.DialTimeout("tcp", core.address, time.Second); err == nil {
			_ = conn.Close()
			return core, nil
		}
		select {
		case <-core.done:
			core.cancel()
			return nil, core.err
		case <-deadline:
			core.stop()
			return nil, fmt.Errorf("the test core did not start within %s", testCoreReadyTimeout)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (t *outboundTest) coreCommand(ctx context.Context, config []byte, args ...string) (*exec.Cmd, *bytes.Buffer) {
	cmd := exec.CommandContext(ctx, t.executablePath, args...)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+t.assetsPath)
	// A process group of its own: killProcessTree signals the whole group of a core.
	setProcAttributes(cmd)
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(config)
	output := new(bytes.Buffer)
	cmd.Stdout = output
	cmd.Stderr = output
	return cmd, output
}

// coreFailure returns the reason a core printed for not starting, or else how its process ended.
func coreFailure(output string, err error) error {
	_, reason, found := strings.Cut(output, "Failed to start: ")
	if !found {
		return fmt.Errorf("the test core stopped early: %w", err)
	}
	reason = strings.TrimPrefix(reason, "main: failed to load config files: [stdin:] > ")
	return errors.New(strings.TrimSpace(reason))
}

// coreConfig puts the outbounds of the probes, and the outbounds those connect through, behind
// one SOCKS proxy on the loopback address. The user name picks the outbound.
func (t *outboundTest) coreConfig(probes []*outboundProbe, port int, password string) ([]byte, error) {
	needed := make([]bool, len(t.outbounds))
	if len(t.dns) > 0 {
		t.need(needed, 0) // DNS queries leave through the first outbound
	}

	accounts := make([]any, 0, len(probes))
	rules := make([]any, 0, len(probes))
	for i, probe := range probes {
		t.need(needed, probe.index)
		user := proxyUser(i)
		accounts = append(accounts, map[string]any{"user": user, "pass": password})
		rules = append(rules, map[string]any{"type": "field", "user": []string{user}, "outboundTag": probe.result.GetTag()})
	}

	outbounds := make([]any, 0, len(t.outbounds))
	for i, outbound := range t.outbounds {
		if needed[i] {
			prepareForTestCore(outbound)
			outbounds = append(outbounds, outbound)
		}
	}

	config := map[string]any{
		"log": map[string]any{"access": "none", "loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen":   "127.0.0.1",
			"port":     port,
			"protocol": "socks",
			"settings": map[string]any{"auth": "password", "accounts": accounts},
		}},
		"outbounds": outbounds,
		"routing":   map[string]any{"rules": rules},
	}
	if len(t.dns) > 0 {
		config["dns"] = t.dns
	}
	return json.Marshal(config)
}

// prepareForTestCore changes what would disturb the running core or does not work behind the test proxy.
func prepareForTestCore(outbound map[string]any) {
	if settings := object(outbound, "settings"); settings != nil {
		// A second reverse connection would take traffic away from the running core.
		delete(settings, "reverse")
		if outboundProtocol(outbound) == Wireguard {
			settings["noKernelTun"] = true // leave the kernel's interfaces and routes alone
		}
	}
	// Both stand for an address of the client's connection, which is a loopback address here.
	if via := outbound["sendThrough"]; via == "origin" || via == "srcip" {
		delete(outbound, "sendThrough")
	}
}

// request times a request over a new connection. Unless the real delay is wanted, it then times a
// second one over the same connection and looks up where the traffic leaves.
func (t *outboundTest) request(ctx context.Context, proxy *url.URL, result *common.OutboundTestResult) {
	transport := &http.Transport{Proxy: http.ProxyURL(proxy)}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		// A redirect is an answer too. Following it would add another connection to the delay.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	testCtx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()

	first, err := timeRequest(testCtx, client, t.url)
	if err != nil {
		result.Error = t.describe(err)
		return
	}
	result.Success = true
	result.HttpStatus = uint32(first.status)
	result.Delay = milliseconds(first.total)
	result.FirstByteDelay = milliseconds(first.firstByte)
	if first.tls > 0 {
		result.TlsDelay = milliseconds(first.tls)
	}
	if t.mode == testModeReal {
		return
	}

	if second, err := timeRequest(testCtx, client, t.url); err == nil {
		result.Delay = milliseconds(second.total)
	}
	result.ExitIp, result.ExitCountry = lookupExit(ctx, client)
}

type requestTiming struct {
	status                int
	tls, firstByte, total time.Duration
}

// timeRequest accepts any answer, an HTTP error as well, because all of them prove that the outbound works.
func timeRequest(ctx context.Context, client *http.Client, target string) (requestTiming, error) {
	var timing requestTiming
	var tlsStart time.Time
	start := time.Now()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeStart:    func() { tlsStart = time.Now() },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { timing.tls = time.Since(tlsStart) },
		GotFirstResponseByte: func() { timing.firstByte = time.Since(start) },
	})
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return requestTiming{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return requestTiming{}, err
	}
	defer response.Body.Close()
	timing.total = time.Since(start)
	timing.status = response.StatusCode
	// Only a connection whose last answer was read to the end is used again.
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxTestBody))
	return timing, nil
}

// lookupExit asks Cloudflare which address and country a request through the outbound comes from.
// This is extra information, so a failure leaves it empty.
func lookupExit(ctx context.Context, client *http.Client) (ip, country string) {
	ctx, cancel := context.WithTimeout(ctx, exitLookupTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, exitLookupURL, nil)
	if err != nil {
		return "", ""
	}
	response, err := client.Do(request)
	if err != nil {
		return "", ""
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4<<10))
	return parseExit(string(body))
}

func parseExit(trace string) (ip, country string) {
	for line := range strings.Lines(trace) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "ip":
			if address, err := netip.ParseAddr(value); err == nil {
				ip = address.String()
			}
		case "loc":
			if len(value) == 2 {
				country = value
			}
		}
	}
	return ip, country
}

func (t *outboundTest) describe(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Sprintf("no answer within %s", t.timeout)
	}
	// Reads and writes only happen on the connection to the test core, whose address says nothing.
	var netErr *net.OpError
	if errors.Is(err, io.EOF) || errors.As(err, &netErr) && (netErr.Op == "read" || netErr.Op == "write") {
		return "the connection was closed before an answer came back"
	}
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		err = requestErr.Err // without the test URL, which is the same for all
	}
	return err.Error()
}

func (c *testCore) proxyFor(probe int) *url.URL {
	return &url.URL{Scheme: "socks5", Host: c.address, User: url.UserPassword(proxyUser(probe), c.password)}
}

func (c *testCore) stop() {
	c.cancel()
	<-c.done
}

func proxyUser(probe int) string {
	return "outbound-" + strconv.Itoa(probe)
}

// directServerAddress returns the address of the outbound's server when dialing it from here tests
// the same path that the outbound takes. Otherwise it returns "": the outbound has no server or
// uses UDP, or it does not leave through the node's default route.
func directServerAddress(outbound map[string]any) string {
	switch outboundProtocol(outbound) {
	case Vless, Vmess, Trojan, Shadowsocks, "socks", "http":
	default:
		return ""
	}

	stream := object(outbound, "streamSettings")
	sockopt := object(stream, "sockopt")
	if len(dialerTags(outbound)) > 0 || isSet(outbound["sendThrough"]) || isSet(sockopt["interface"]) || isSet(sockopt["mark"]) {
		return ""
	}

	network, _ := stream["network"].(string)
	if method, _ := stream["method"].(string); method != "" {
		network = method
	}
	switch strings.ToLower(network) {
	case "", "raw", "tcp", "ws", "websocket", "grpc", "httpupgrade":
	case "xhttp", "splithttp":
		// With h3 as the only ALPN, XHTTP runs over QUIC.
		if strings.Trim(fmt.Sprint(object(stream, "tlsSettings")["alpn"]), "[]") == "h3" {
			return ""
		}
	default:
		return ""
	}

	server := object(outbound, "settings")
	for _, key := range []string{"vnext", "servers"} {
		if list, _ := server[key].([]any); len(list) > 0 {
			server, _ = list[0].(map[string]any)
		}
	}
	host, _ := server["address"].(string)
	if host == "" || server["port"] == nil {
		return ""
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), fmt.Sprint(server["port"]))
}

// dialerTags lists the outbounds that an outbound connects through. dialerProxy can be set in any
// sockopt, such as the one of XHTTP's downloadSettings.
func dialerTags(value any) []string {
	var tags []string
	switch value := value.(type) {
	case map[string]any:
		for key, child := range value {
			if key == "proxySettings" {
				key, child = "dialerProxy", object(value, key)["tag"]
			}
			if tag, _ := child.(string); tag != "" && key == "dialerProxy" {
				tags = append(tags, tag)
			}
			tags = append(tags, dialerTags(child)...)
		}
	case []any:
		for _, child := range value {
			tags = append(tags, dialerTags(child)...)
		}
	}
	return tags
}

// wireguardTunnels identifies the tunnels of a WireGuard outbound by its own key and that of the server.
func wireguardTunnels(outbound map[string]any) []string {
	if outboundProtocol(outbound) != Wireguard {
		return nil
	}
	settings := object(outbound, "settings")
	peers, _ := settings["peers"].([]any)
	tunnels := make([]string, 0, len(peers))
	for _, peer := range peers {
		peer, _ := peer.(map[string]any)
		tunnels = append(tunnels, fmt.Sprint(settings["secretKey"], peer["publicKey"]))
	}
	return tunnels
}

func outboundProtocol(outbound map[string]any) string {
	protocol, _ := outbound["protocol"].(string)
	return strings.ToLower(protocol)
}

func object(parent map[string]any, key string) map[string]any {
	child, _ := parent[key].(map[string]any)
	return child
}

// isSet reports whether an optional JSON string or number has a value other than its default.
func isSet(value any) bool {
	return value != nil && value != "" && value != 0.0
}

func milliseconds(delay time.Duration) int64 {
	return max(delay.Milliseconds(), 1)
}

func failProbes(probes []*outboundProbe, err error) {
	for _, probe := range probes {
		probe.result.Error = err.Error()
	}
}
