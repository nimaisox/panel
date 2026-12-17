package main

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestConnections(t *testing.T) {
	var i inboundConfig
	if e := json.Unmarshal([]byte(`{"protocol":"vless","port":"443","streamSettings":{"network":"ws","security":"tls","wsSettings":{"path":"/echo?a=b","headers":{"Host":"ws.example"}}}}`), &i); e != nil {
		t.Fatal(e)
	}
	h := host{Remark: "کاربر {USERNAME}", SNI: []string{"tls.example"}, Fingerprint: "chrome"}
	c, ok := i.connection(h, "2001:db8::1", "alice", "sample", "", "")
	if !ok {
		t.Fatal("unsupported")
	}
	u, e := url.Parse(c.link())
	if e != nil || u.Host != "[2001:db8::1]:443" || u.Query().Get("sni") != "tls.example" || u.Query().Get("host") != "ws.example" || u.Query().Get("path") != "/echo?a=b" || u.Fragment != "کاربر alice" {
		t.Fatal("vless")
	}
	c.protocol = "trojan"
	c.password = "s@x:/?#"
	u, e = url.Parse(c.link())
	if e != nil || u.User.Username() != c.password {
		t.Fatal("trojan userinfo")
	}
	c.protocol = "vmess"
	b, e := base64.StdEncoding.DecodeString(strings.TrimPrefix(c.link(), "vmess://"))
	if e != nil || !json.Valid(b) {
		t.Fatal("vmess")
	}
	pin := "test"
	h.Pin = &pin
	if _, ok = i.connection(h, "host.example", "alice", "id", "", ""); ok {
		t.Fatal("discarded certificate pin")
	}
}

func TestSS2022(t *testing.T) {
	var i inboundConfig
	i.Protocol = "shadowsocks"
	i.Port = json.RawMessage("1080")
	i.Settings.Method = "2022-blake3-aes-128-gcm"
	i.Settings.Password = "server"
	c, ok := i.connection(host{}, "example.org", "alice", "", "aes-256-gcm", "password")
	if !ok || c.method != i.Settings.Method || c.password != "server:XohImNooBHFR0OVvjcYpJw==" {
		t.Fatal("2022 derivation")
	}
}

func TestSubscriptionPath(t *testing.T) {
	t.Setenv("SUBSCRIPTION_PATH", "fallback")
	t.Setenv("XRAY_SUBSCRIPTION_PATH", "/custom/tokens/")
	if path, err := subscriptionPath(); err != nil || path != "/custom/tokens/" {
		t.Fatal("subscription prefix")
	}
	for _, p := range []string{"../sub", "api/users", "{wild}", "/"} {
		t.Setenv("XRAY_SUBSCRIPTION_PATH", p)
		if _, err := subscriptionPath(); err == nil {
			t.Fatal("unsafe prefix", p)
		}
	}
}
