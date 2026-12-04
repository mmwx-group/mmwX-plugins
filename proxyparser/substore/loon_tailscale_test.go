package substore

import (
	"strings"
	"testing"
)

// 上游 Sub-Store 73d4ed1a「exports a mihomo Tailscale node to Loon」与
// 「round-trips Loon Tailscale with optional authentication and explicit settings」的输出部分。
func TestLoonTailscaleUpstream73d4ed1a(t *testing.T) {
	p := NewLoonProducer()
	cases := []struct {
		proxy Proxy
		want  string
	}{
		// mihomo 节点:空 auth-key 不写,exit-node 的 auto:any 写成 auto
		{Proxy{"name": "Tailnet", "type": "tailscale", "control-url": "https://headscale.example.com", "auth-key": "",
			"exit-node": "auto:any", "accept-routes": false, "udp": false, "ip-version": "ipv6-prefer"},
			`Tailnet=tailscale,control-url="https://headscale.example.com",exit-node=auto,accept-routes=false,udp=false,ip-mode=prefer-v6`},
		{Proxy{"name": "Tailnet", "type": "tailscale", "udp": true}, `Tailnet=tailscale,udp=true`},
		// exit-node 空串写成 none;带逗号的 hostname 加引号
		{Proxy{"name": "Web Login", "type": "tailscale", "hostname": "loon,device", "exit-node": "", "udp": true},
			`Web Login=tailscale,hostname="loon,device",exit-node=none,udp=true`},
		{Proxy{"name": "Exit", "type": "tailscale", "control-url": "https://headscale.example.com/?key=a,b", "auth-key": "test-key=",
			"hostname": "loon-device", "exit-node": "auto:any", "accept-routes": false, "accept-dns": true, "magic-dns": false,
			"path-mode": "derp", "mtu": 1200, "idle-session-timeout": 0, "ip-version": "v4-only",
			"server-dns": []interface{}{"system", "https://dns.example.com/dns-query"}, "udp": false, "block-quic": "off"},
			`Exit=tailscale,control-url="https://headscale.example.com/?key=a,b",auth-key="test-key=",hostname=loon-device,exit-node=auto,` +
				`accept-routes=false,accept-dns=true,magic-dns=false,path-mode=derp,mtu=1200,idle-session-timeout=0,udp=false,ip-mode=v4-only,` +
				`block-quic=false,server-dns="system,https://dns.example.com/dns-query"`},
		// JSON 来的数字是 float64;名字里的 = 和 , 去掉
		{Proxy{"name": "a=b,c", "type": "tailscale", "mtu": float64(1280), "exit-node": "100.64.0.1", "block-quic": "on"},
			`abc=tailscale,exit-node=100.64.0.1,mtu=1280,block-quic=true`},
	}
	for _, c := range cases {
		got, err := p.ProduceOne(c.proxy, "", nil)
		if err != nil {
			t.Fatalf("%s: %v", c.proxy["name"], err)
		}
		if got != c.want {
			t.Fatalf("%s:\n got  %s\n want %s", c.proxy["name"], got, c.want)
		}
	}

	// 整份订阅里 Tailscale 不再被跳过
	out, err := p.Produce([]Proxy{{"name": "TS", "type": "tailscale"}}, "", nil)
	if err != nil || !strings.Contains(out.(string), "TS=tailscale\n") {
		t.Fatalf("%q %v", out, err)
	}
}
