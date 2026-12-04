package substore

import (
	"strings"
	"testing"
)

const loonTestUUID = "0f6f1d0e-3f45-4c1e-9b32-2f0b5c9a7e11"

// 上游 Sub-Store 08b272c5「round-trips Loon gRPC for VLESS, VMess AEAD, and Trojan」的输出部分
// (Go 没有 Loon 整行解析器,节点按上游解析结果手写)。
func TestLoonGrpcUpstream08b272c5(t *testing.T) {
	p := NewLoonProducer()
	publicKey := strings.Repeat("A", 43)
	cases := []struct {
		proxy Proxy
		want  string
	}{
		{Proxy{"type": "vless", "name": "VLESS", "server": "example.com", "port": 443, "uuid": loonTestUUID,
			"network": "grpc", "tls": true, "sni": "sni.example.com", "alpn": []interface{}{"h2"}, "udp": true,
			"reality-opts": map[string]interface{}{"public-key": publicKey, "short-id": "0012"},
			"grpc-opts": map[string]interface{}{
				"grpc-service-name": "/edge,a/Bridge|BridgeMulti", "_grpc-type": "multi", "_grpc-authority": "authority.example.com",
			},
			"_loon_grpc_mux_max_streams": 16},
			`VLESS=vless,example.com,443,"` + loonTestUUID + `",transport=grpc,grpc-service-name="/edge,a/Bridge|BridgeMulti",grpc-mode=multi,grpc-mux-max-streams=16,host=authority.example.com,over-tls=true,alpn="h2",sni=sni.example.com,public-key="` + publicKey + `",short-id=0012,udp=true`},
		// grpc-service-name 为空串时加引号;不加密的 VMess gRPC 写 over-tls=false,alterId 固定 0
		{Proxy{"type": "vmess", "name": "VMess", "server": "example.com", "port": 8080, "uuid": loonTestUUID, "cipher": "aes-128-gcm",
			"alterId": 0, "network": "grpc", "tls": false, "udp": false,
			"grpc-opts":                  map[string]interface{}{"grpc-service-name": "", "_grpc-type": "gun"},
			"_loon_grpc_mux_max_streams": "1"},
			`VMess=vmess,example.com,8080,aes-128-gcm,"` + loonTestUUID + `",transport=grpc,grpc-service-name="",grpc-mode=gun,grpc-mux-max-streams=1,over-tls=false,alterId=0`},
		{Proxy{"type": "trojan", "name": "Trojan", "server": "example.com", "port": 443, "password": "secret", "network": "grpc", "tls": true,
			"grpc-opts": map[string]interface{}{"grpc-service-name": "trojan-grpc"}},
			`Trojan=trojan,example.com,443,"secret",transport=grpc,grpc-service-name=trojan-grpc,over-tls=true`},
		// Clash 的 Trojan 写了 tls: false 也按 TLS 输出(上游「keeps TLS ... for Clash Trojan gRPC input」)
		{Proxy{"type": "trojan", "name": "Trojan", "server": "example.com", "port": 443, "password": "secret", "network": "grpc", "tls": false},
			`Trojan=trojan,example.com,443,"secret",transport=grpc,over-tls=true`},
		// 没写 tls 的 VLESS REALITY 算 TLS;gRPC 的 SNI 写 sni=(不是 tls-name=)
		{Proxy{"type": "vless", "name": "R", "server": "example.com", "port": 443, "uuid": loonTestUUID, "network": "grpc",
			"servername": "sni.example.com", "reality-opts": map[string]interface{}{"public-key": "key"}},
			`R=vless,example.com,443,"` + loonTestUUID + `",transport=grpc,over-tls=true,sni=sni.example.com,public-key="key"`},
		{Proxy{"type": "vmess", "name": "T", "server": "example.com", "port": 443, "uuid": loonTestUUID, "cipher": "auto", "network": "grpc",
			"tls": true, "servername": "sni.example.com", "aead": true, "grpc-opts": map[string]interface{}{"grpc-service-name": "svc"}},
			`T=vmess,example.com,443,auto,"` + loonTestUUID + `",transport=grpc,grpc-service-name=svc,over-tls=true,sni=sni.example.com,alterId=0`},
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
}

// 上游 08b272c5「rejects invalid Loon gRPC configuration」:非 AEAD、alpn 不是 h2、未知 grpc-mode、
// REALITY 缺 TLS、grpc-mux-max-streams 越界,整条跳过。
func TestLoonGrpcRejectsInvalid(t *testing.T) {
	p := NewLoonProducer()
	base := func(extra Proxy) Proxy {
		proxy := Proxy{"type": "vmess", "name": "VMess", "server": "example.com", "port": 443, "uuid": loonTestUUID, "network": "grpc"}
		for k, v := range extra {
			proxy[k] = v
		}
		return proxy
	}
	for _, c := range []struct {
		settings Proxy
		reason   string
	}{
		{Proxy{"aead": false}, "VMess gRPC requires AEAD"},
		{Proxy{"alterId": 1}, "VMess gRPC requires AEAD"},
		{Proxy{"alpn": []interface{}{"h2", "h3"}}, "alpn must be h2"},
		{Proxy{"grpc-opts": map[string]interface{}{"_grpc-type": "other"}}, "grpc-mode must be gun or multi"},
		{Proxy{"reality-opts": map[string]interface{}{"public-key": "key"}, "sni": "sni.example.com", "tls": false}, "gRPC REALITY requires a public-key, sni and TLS"},
		{Proxy{"reality-opts": map[string]interface{}{"public-key": "key"}, "tls": true}, "gRPC REALITY requires a public-key, sni and TLS"},
		{Proxy{"reality-opts": map[string]interface{}{"public-key": " "}, "sni": "sni.example.com", "tls": true}, "gRPC REALITY requires a public-key, sni and TLS"},
		{Proxy{"_loon_grpc_mux_max_streams": 0}, "grpc-mux-max-streams must be 1–16"},
		{Proxy{"_loon_grpc_mux_max_streams": 17}, "grpc-mux-max-streams must be 1–16"},
		{Proxy{"_loon_grpc_mux_max_streams": 1.5}, "grpc-mux-max-streams must be 1–16"},
	} {
		out, err := p.ProduceOne(base(c.settings), "", nil)
		if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Fatalf("%v: 应报 %q, 得到 %q / %v", c.settings, c.reason, out, err)
		}
	}
	// 整份订阅里被拒的那条跳过,其余照常
	out, err := p.Produce([]Proxy{base(Proxy{"aead": false, "name": "bad"}), base(Proxy{"name": "ok"})}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := out.(string); !strings.Contains(s, "ok=vmess,") || strings.Contains(s, "bad=vmess") {
		t.Fatalf("整份输出不对:\n%s", s)
	}
}
