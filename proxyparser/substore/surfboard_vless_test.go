package substore

import (
	"strings"
	"testing"
)

func surfboardVlessProxy(extra Proxy) Proxy {
	p := Proxy{"name": "VLESS", "type": "vless", "server": "vless.example.com", "port": 443, "uuid": surgeTestUUID}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

// 上游 b90aab77「round-trips Surfboard VLESS transport options」:TLS / WebSocket / HTTPUpgrade / gRPC / XHTTP。
func TestSurfboardVLESSTransports(t *testing.T) {
	prefix := "VLESS=vless,vless.example.com,443,username=" + surgeTestUUID
	for _, tc := range []struct {
		extra Proxy
		want  string
	}{
		{Proxy{"tls": true, "skip-cert-verify": false, "disable-sni": true, "alpn": []interface{}{"h2", "http/1.1"},
			"udp": false, "block-quic": "off", "underlying-proxy": "Relay"},
			`tls=true,skip-cert-verify=false,sni=off,alpn="h2,http/1.1",udp-relay=false,block-quic=off,underlying-proxy=Relay`},
		{Proxy{"network": "ws", "tls": true, "ws-opts": map[string]interface{}{"path": "/ws", "headers": map[string]string{"Host": "cdn.example.com"}}},
			"ws=true,ws-path=/ws,ws-headers=Host:cdn.example.com,tls=true"},
		{Proxy{"network": "ws", "tls": true, "ws-opts": map[string]interface{}{"path": "/upgrade", "v2ray-http-upgrade": true}},
			"ws=true,ws-http-upgrade=true,ws-path=/upgrade,tls=true"},
		{Proxy{"network": "grpc", "tls": true, "grpc-opts": map[string]interface{}{"grpc-service-name": "/edge/tunnel", "_grpc-type": "multi", "_grpc-authority": "grpc.example.com"}},
			"grpc=true,grpc-service-name=/edge/tunnel,grpc-mode=multi,grpc-authority=grpc.example.com,tls=true"},
		{Proxy{"network": "xhttp", "tls": true, "xhttp-opts": map[string]interface{}{
			"path": "/edge?a=1,2", "host": "cdn.example.com", "mode": "packet-up", "x-padding-obfs-mode": false,
			"reuse-settings": map[string]interface{}{"h-keep-alive-period": 0}, "headers": map[string]interface{}{"Host": "cdn.example.com", "X-Test": "demo"},
		}}, `xhttp=true,xhttp-path="/edge?a=1,2",xhttp-host=cdn.example.com,xhttp-mode=packet-up,xhttp-padding-obfs=false,xhttp-xmux-keep-alive=0,xhttp-headers=X-Test:demo,tls=true`},
	} {
		got, err := NewSurfboardProducer().produceSingle(surfboardVlessProxy(tc.extra))
		if want := prefix + "," + tc.want; err != nil || got != want {
			t.Errorf("\n got  %s (%v)\n want %s", got, err, want)
		}
	}
}

// 上游「produces Surfboard VLESS from a RAW REALITY share link」(链接解析出的样子:tls 为真、
// skip-cert-verify 为真、encryption=none、udp 为真)。
func TestSurfboardVLESSReality(t *testing.T) {
	key := strings.Repeat("A", 43)
	got, err := NewSurfboardProducer().produceSingle(surfboardVlessProxy(Proxy{
		"server": "192.0.2.1", "network": "raw", "tls": true, "skip-cert-verify": true, "encryption": "none", "udp": true,
		"flow": "xtls-rprx-vision", "servername": "sni.example.com",
		"reality-opts": map[string]interface{}{"public-key": key, "short-id": "0012"},
	}))
	want := "VLESS=vless,192.0.2.1,443,username=" + surgeTestUUID + ",flow=xtls-rprx-vision,reality-public-key=" + key +
		",reality-short-id=0012,sni=sni.example.com,udp-relay=true"
	if err != nil || got != want {
		t.Fatalf("\n got  %s (%v)\n want %s", got, err, want)
	}
}

// 上游「skips incompatible Surfboard VLESS security and transport combinations」+「allows only documented flow values」。
func TestSurfboardVLESSSkipsUnsupported(t *testing.T) {
	flow := "xtls-rprx-vision"
	reality := map[string]interface{}{"public-key": strings.Repeat("A", 43)}
	if _, err := NewSurfboardProducer().produceSingle(surfboardVlessProxy(Proxy{"network": "grpc", "reality-opts": reality})); err != nil {
		t.Fatalf("gRPC + REALITY 应输出: %v", err)
	}
	for name, extra := range map[string]Proxy{
		"grpc-plain":        {"network": "grpc"},
		"grpc-vision":       {"network": "grpc", "flow": flow, "reality-opts": reality},
		"ws-reality":        {"network": "ws", "reality-opts": reality},
		"ws-tls-vision":     {"network": "ws", "tls": true, "flow": flow, "encryption": "none"},
		"xhttp-vision":      {"network": "xhttp", "flow": flow, "reality-opts": reality},
		"tcp-vision-plain":  {"network": "tcp", "flow": flow},
		"typo-flow":         {"tls": true, "flow": "typo"},
		"kcp":               {"network": "kcp", "tls": true},
		"no-uuid":           {"uuid": " "},
		"reality-no-key":    {"reality-opts": map[string]interface{}{"short-id": "01"}},
		"xhttp-download":    {"network": "xhttp", "tls": true, "xhttp-opts": map[string]interface{}{"download-settings": map[string]interface{}{"server": "d.example.com"}}},
		"ws-header-pipe":    {"network": "ws", "ws-opts": map[string]interface{}{"headers": map[string]interface{}{"X-Token": "alpha|beta"}}},
		"xhttp-header-pipe": {"network": "xhttp", "xhttp-opts": map[string]interface{}{"headers": map[string]interface{}{"X-Token": "alpha|beta"}}},
		"newline-in-path":   {"network": "ws", "ws-opts": map[string]interface{}{"path": "/a\nb"}},
	} {
		if got, err := NewSurfboardProducer().produceSingle(surfboardVlessProxy(extra)); err == nil {
			t.Errorf("%s 应跳过,实际 %s", name, got)
		}
	}
	for _, f := range []string{"xtls-rprx-vision", "xtls-rprx-vision-udp443"} {
		got, err := NewSurfboardProducer().produceSingle(surfboardVlessProxy(Proxy{"tls": true, "flow": f}))
		if err != nil || !strings.Contains(got, ",flow="+f+",") {
			t.Errorf("flow %s: %q %v", f, got, err)
		}
	}
}

// 上游「quotes Surfboard VLESS parameter values containing semicolons or whitespace」与
// 「reparses escaped Surfboard VLESS transport paths and headers」:引号与反斜杠转义。
func TestSurfboardVLESSQuotesValues(t *testing.T) {
	for _, path := range []string{"/edge;a=1", "/edge?a=1 2"} {
		got, err := NewSurfboardProducer().produceSingle(surfboardVlessProxy(Proxy{
			"network": "xhttp", "xhttp-opts": map[string]interface{}{"path": path}, "underlying-proxy": "Next Proxy",
		}))
		if err != nil || !strings.Contains(got, `,xhttp-path="`+path+`"`) || !strings.Contains(got, `,underlying-proxy="Next Proxy"`) {
			t.Errorf("%s: %q %v", path, got, err)
		}
	}
	for _, network := range []string{"ws", "xhttp"} {
		got, err := NewSurfboardProducer().produceSingle(surfboardVlessProxy(Proxy{
			"network": network, "tls": true,
			network + "-opts": map[string]interface{}{"path": `/edge?a=1,"2"\tail`,
				"headers": map[string]interface{}{"X-Test": `"a,b" \path`, "X-Next": "last"}},
		}))
		if err != nil || !strings.Contains(got, `,`+network+`-path="/edge?a=1,\"2\"\\tail"`) ||
			!strings.Contains(got, `,`+network+`-headers="X-Next:last|X-Test:\"a,b\" \\path"`) {
			t.Errorf("%s: %q %v", network, got, err)
		}
	}
	// 空串也要写成 ""
	got, _ := NewSurfboardProducer().produceSingle(surfboardVlessProxy(Proxy{"network": "xhttp", "xhttp-opts": map[string]interface{}{"session-table": ""}}))
	if !strings.Contains(got, `,xhttp-session-table=""`) {
		t.Errorf("空串: %s", got)
	}
}

// VLESS Encryption:Vision 配 Encryption 时不挑传输;none 不写。
func TestSurfboardVLESSEncryption(t *testing.T) {
	enc := "mlkem768x25519plus.native.1rtt." + strings.Repeat("A", 43)
	got, err := NewSurfboardProducer().produceSingle(surfboardVlessProxy(Proxy{"network": "ws", "flow": "xtls-rprx-vision", "encryption": enc}))
	if err != nil || !strings.Contains(got, ",flow=xtls-rprx-vision,encryption="+enc) {
		t.Fatalf("got %q %v", got, err)
	}
	got, _ = NewSurfboardProducer().produceSingle(surfboardVlessProxy(Proxy{"tls": true, "encryption": "none"}))
	if strings.Contains(got, "encryption") {
		t.Fatalf("none 不该写: %s", got)
	}
}

// 上游 2a173b88:Surfboard 与 Surge 用同一套节点名清洗。
func TestSurfboardSanitizesProxyNames(t *testing.T) {
	for _, tc := range surgeNameCases {
		got, err := NewSurfboardProducer().produceSingle(Proxy{"type": "http", "name": tc.in, "server": "example.com", "port": 443})
		if want := tc.want + "=http,example.com,443"; err != nil || got != want {
			t.Errorf("%q:\n got  %s (%v)\n want %s", tc.in, got, err, want)
		}
	}
}

// VMess / Trojan 带 HTTPUpgrade 在 Surfboard 仍然跳过(只有 VLESS 支持)。
func TestSurfboardHTTPUpgradeOnlyForVLESS(t *testing.T) {
	_, err := NewSurfboardProducer().produceSingle(Proxy{"name": "vm", "type": "vmess", "server": "a.com", "port": 443, "uuid": surgeTestUUID,
		"network": "ws", "ws-opts": map[string]interface{}{"v2ray-http-upgrade": true}})
	if err == nil {
		t.Fatal("VMess + HTTPUpgrade 应跳过")
	}
}
