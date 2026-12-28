package xray

import "testing"

func TestFreedomThatBlocksEverythingCountsAsBlackhole(t *testing.T) {
	for settings, want := range map[string]string{
		`{"firewall": [{"action": "block", "delay": 0, "logLevel": "none"}]}`:            "blackhole",
		`{"firewall": [{"action": "block", "ip": ["10.0.0.0/8"]}, {"action": "block"}]}`: "freedom",
		`{"firewall": [{"action": "allow"}]}`:                                            "freedom",
		`{}`:                                                                             "freedom",
	} {
		config, err := NewConfig(`{"log": {}, "inbounds": [], "outbounds": [{"tag": "BLOCK", "protocol": "freedom", "settings": `+settings+`}]}`, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := config.outboundProtocolByTag()["BLOCK"]; got != want {
			t.Errorf("%s: %s, want %s", settings, got, want)
		}
	}
}
