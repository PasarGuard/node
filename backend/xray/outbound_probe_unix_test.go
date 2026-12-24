//go:build !windows

package xray

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/config"
)

// outboundTester returns a backend without a running core: outbound tests start their own.
func outboundTester(t *testing.T) *Xray {
	t.Helper()
	executable := resolveXrayBinary(t)
	t.Cleanup(func() {
		processes, err := findXrayProcesses(executable)
		if err != nil {
			t.Fatal(err)
		}
		for _, process := range processes {
			if process.PPID == os.Getpid() {
				t.Errorf("the test core %d is still running", process.PID)
			}
		}
	})
	return &Xray{cfg: &config.Config{XrayExecutablePath: executable, XrayAssetsPath: assetsPath}}
}

func testOutbounds(t *testing.T, x *Xray, request *common.OutboundTestRequest) map[string]*common.OutboundTestResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	response, err := x.TestOutbounds(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	results := make(map[string]*common.OutboundTestResult)
	for i, result := range response.GetResults() {
		if result.GetTag() != request.GetTags()[i] {
			t.Fatalf("result %d is for %q, want %q", i, result.GetTag(), request.GetTags()[i])
		}
		results[result.GetTag()] = result
	}
	return results
}

func TestTestOutboundsThroughTemporaryCore(t *testing.T) {
	x := outboundTester(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/trace" {
			_, _ = fmt.Fprint(w, "ip=203.0.113.7\nloc=DE\n")
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer server.Close()
	original := exitLookupURL
	exitLookupURL = server.URL + "/trace"
	defer func() { exitLookupURL = original }()

	silent, err := net.Listen("tcp", "127.0.0.1:0") // accepts connections and never answers
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	request := &common.OutboundTestRequest{
		Outbounds: fmt.Sprintf(`[%s,
			{"tag": "chained", "protocol": "freedom", "streamSettings": {"sockopt": {"dialerProxy": "direct"}}},
			{"tag": "broken", "protocol": "no-such-protocol"},
			{"tag": "refused", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1}},
			{"tag": "silent", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": %d}},
			{"tag": "back", "protocol": "vless", "settings": {"address": "127.0.0.1", "port": 1, "reverse": {"tag": "r"}}},
			{"tag": "block", "protocol": "blackhole"}
		]`, liveDirect, silent.Addr().(*net.TCPAddr).Port),
		Tags:    []string{"direct", "chained", "broken", "refused", "silent", "back", "block", "missing"},
		Mode:    testModeHTTP,
		Url:     server.URL,
		Timeout: 2,
	}

	results := testOutbounds(t, x, request)
	for _, tag := range []string{"direct", "chained"} {
		result := results[tag]
		if !result.GetSuccess() || result.GetDelay() < 1 || result.GetFirstByteDelay() < 1 || result.GetHttpStatus() != http.StatusFound {
			t.Errorf("%s: %+v", tag, result)
		}
		if result.GetExitIp() != "203.0.113.7" || result.GetExitCountry() != "DE" {
			t.Errorf("%s exit: %q %q", tag, result.GetExitIp(), result.GetExitCountry())
		}
	}
	for tag, want := range map[string]string{
		"broken":  "no-such-protocol",
		"refused": "closed",
		"silent":  "no answer within 2s",
		"back":    "reverse",
		"block":   "blackhole",
		"missing": "no outbound has this tag",
	} {
		if result := results[tag]; result.GetSuccess() || !strings.Contains(result.GetError(), want) {
			t.Errorf("%s: error %q, want %q in it", tag, result.GetError(), want)
		}
	}

	request.Mode = testModeReal
	request.Tags = []string{"direct"}
	if result := testOutbounds(t, x, request)["direct"]; !result.GetSuccess() || result.GetExitIp() != "" {
		t.Errorf("real delay: %+v", result)
	}

	// Only one core at a time, but a plain dial needs none.
	x.testMu.Lock()
	defer x.testMu.Unlock()
	request.Mode = testModeTCP
	request.Tags = []string{"silent", "refused", "direct"}
	results = testOutbounds(t, x, request)
	if result := results["silent"]; !result.GetSuccess() || result.GetMode() != testModeTCP {
		t.Errorf("dial: %+v", result)
	}
	if result := results["refused"]; result.GetSuccess() || !strings.Contains(result.GetError(), "refused") {
		t.Errorf("dial to a closed port: %+v", result)
	}
	if result := results["direct"]; result.GetMode() != testModeHTTP || !strings.Contains(result.GetError(), "another outbound test") {
		t.Errorf("second test: %+v", result)
	}
}

func TestTestOutboundsStopsWithItsCaller(t *testing.T) {
	x := outboundTester(t)

	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	_, err = x.TestOutbounds(ctx, &common.OutboundTestRequest{
		Outbounds: "[" + liveDirect + "]",
		Tags:      []string{"direct"},
		Mode:      testModeReal,
		Url:       "http://" + silent.Addr().String(),
		Timeout:   30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("the test went on for %s after its caller left", elapsed)
	}
}
