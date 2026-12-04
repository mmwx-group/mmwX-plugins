package substore

import (
	"strings"
	"testing"
)

func loonVlessProxy(extra Proxy) Proxy {
	proxy := Proxy{"type": "vless", "name": "Vision", "server": "example.com", "port": 443, "uuid": loonTestUUID}
	for k, v := range extra {
		proxy[k] = v
	}
	return proxy
}

// 上游 Sub-Store 85948dcf / f01b6ad7「produces Loon VLESS reality websocket lines with encryption and Vision」:
// 开了 VLESS Encryption 的 Vision 可以走 ws;encryption-public-keys 不加引号。
func TestLoonVlessEncryptionRealityWsUpstream(t *testing.T) {
	publicKey := strings.Repeat("A", 43)
	got, err := NewLoonProducer().ProduceOne(Proxy{
		"type": "vless", "name": "Loon Reality", "server": "vless.example.com", "port": 443, "uuid": loonTestUUID,
		"tls": true, "sni": "sni.example.com", "flow": "xtls-rprx-vision",
		"encryption": "mlkem768x25519plus.native.1rtt." + publicKey,
		"network":    "ws", "ws-opts": map[string]interface{}{"path": "/ws", "headers": map[string]interface{}{"Host": "cdn.example.com"}},
		"reality-opts":     map[string]interface{}{"public-key": "pubkey", "short-id": "08"},
		"skip-cert-verify": true,
	}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := `Loon Reality=vless,vless.example.com,443,"` + loonTestUUID + `",transport=ws,path=/ws,host=cdn.example.com,over-tls=true,skip-cert-verify=true,encryption-mode=native,encryption-rtt=1rtt,encryption-public-keys=` + publicKey + `,flow=xtls-rprx-vision,sni=sni.example.com,public-key="pubkey",short-id=08`
	if got != want {
		t.Fatalf("\n got  %s\n want %s", got, want)
	}
}

// 上游 85948dcf「requires TCP with TLS or REALITY for Loon VLESS Vision without encryption」
// 与「rejects incomplete REALITY in the Loon VLESS Vision producer」。
func TestLoonVlessVisionRequiresTCPSecurity(t *testing.T) {
	p := NewLoonProducer()
	for _, settings := range []Proxy{
		{"flow": "xtls-rprx-vision", "network": "ws", "tls": true},
		{"flow": "xtls-rprx-vision", "network": "http", "tls": true, "encryption": "none"},
		{"flow": "xtls-rprx-vision", "network": "xhttp", "tls": true},
		{"flow": "xtls-rprx-vision", "network": "grpc", "tls": true},
		{"flow": "xtls-rprx-vision", "network": "tcp", "tls": false},
		{"flow": "xtls-rprx-vision-udp443", "tls": "false"},
	} {
		_, err := p.ProduceOne(loonVlessProxy(settings), "", nil)
		if err == nil || !strings.Contains(err.Error(), "requires TCP with TLS or REALITY") {
			t.Fatalf("%v: 应报 requires TCP with TLS or REALITY, 得到 %v", settings, err)
		}
	}
	for _, settings := range []Proxy{
		{"flow": "xtls-rprx-vision", "network": "tcp", "tls": true},
		{"flow": "xtls-rprx-vision", "reality-opts": map[string]interface{}{"public-key": strings.Repeat("A", 43)}},
		{"flow": "xtls-rprx-vision-udp443", "tls": "true"},
	} {
		out, err := p.ProduceOne(loonVlessProxy(settings), "", nil)
		if err != nil || !strings.Contains(out, ",flow="+settings["flow"].(string)) {
			t.Fatalf("%v: %q %v", settings, out, err)
		}
	}
	// 不认的 flow 照旧跳过
	if _, err := p.ProduceOne(loonVlessProxy(Proxy{"flow": "xtls-rprx-direct", "tls": true}), "", nil); err == nil {
		t.Fatal("xtls-rprx-direct 应跳过")
	}
	// REALITY 没有非空 public-key:不论带不带 flow 都跳过
	for _, reality := range []map[string]interface{}{{"short-id": "08"}, {"public-key": ""}, {"public-key": " \t "}} {
		for _, flow := range []string{"xtls-rprx-vision", ""} {
			_, err := p.ProduceOne(loonVlessProxy(Proxy{"network": "tcp", "tls": false, "flow": flow, "reality-opts": reality}), "", nil)
			if err == nil || !strings.Contains(err.Error(), "Loon VLESS REALITY requires a non-blank public-key") {
				t.Fatalf("%v / %q: 应报 REALITY public-key, 得到 %v", reality, flow, err)
			}
		}
	}
}

// 上游 85948dcf / f01b6ad7「validates Loon VLESS Encryption padding probabilities and ranges」。
func TestLoonVlessEncryptionPadding(t *testing.T) {
	p := NewLoonProducer()
	key := strings.Repeat("A", 43)
	produce := func(encryption string) (string, error) {
		return p.ProduceOne(loonVlessProxy(Proxy{"network": "tcp", "encryption": encryption}), "", nil)
	}
	for _, c := range []struct{ padding, reason string }{
		{"100-1-1", "lengths of at least 35"},
		{"99-35-35", "first group requires probability 100"},
		{"100-35-34", "lengths of at least 35"},
		{"100--1-35", "lengths of at least 35"},
		{"100-36-35", "ordered non-negative integer bounds"},
		{"100-35-35.50-5-1", "ordered non-negative integer bounds"},
		{"100-35-35.50--1-1", "ordered non-negative integer bounds"},
		{"100-35-35.101-0-1", "probabilities from 0 to 100"},
		{"100-35-35.50-0-99999999999999999999", "ordered non-negative integer bounds"},
	} {
		_, err := produce("mlkem768x25519plus.native.0rtt." + c.padding + "." + key)
		if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Fatalf("%s: 应报 %q, 得到 %v", c.padding, c.reason, err)
		}
	}
	for _, padding := range []string{"100-35-35", "100-35-36.75-0-1.50-0-0"} {
		out, err := produce("mlkem768x25519plus.native.0rtt." + padding + "." + key)
		if err != nil || !strings.Contains(out, ",encryption-padding="+padding) {
			t.Fatalf("%s: %q %v", padding, out, err)
		}
	}
	// 格式不对:方法、模式、RTT 不认,或者没有公钥
	for _, encryption := range []string{
		"mlkem768x25519.native.0rtt." + key,
		"mlkem768x25519plus.other.0rtt." + key,
		"mlkem768x25519plus.native.2rtt." + key,
		"mlkem768x25519plus.native.0rtt",
		"mlkem768x25519plus.native.0rtt.100-35-35",
		"mlkem768x25519plus.native.0rtt.." + key,
		"mlkem768x25519plus",
	} {
		_, err := produce(encryption)
		if err == nil || !strings.Contains(err.Error(), "Unsupported VLESS encryption format") {
			t.Fatalf("%s: 应报格式错, 得到 %v", encryption, err)
		}
	}
	// 多把公钥用点连着,原样写、不加引号;encryption 为 none / 空等于没开
	keys := key + "." + strings.Repeat("B", 43)
	out, err := produce("mlkem768x25519plus.xorpub.1rtt." + keys)
	if err != nil || !strings.Contains(out, ",encryption-mode=xorpub,encryption-rtt=1rtt,encryption-public-keys="+keys) || strings.Contains(out, "encryption-padding") {
		t.Fatalf("%q %v", out, err)
	}
	for _, encryption := range []string{"none", ""} {
		out, err := produce(encryption)
		if err != nil || strings.Contains(out, "encryption-") {
			t.Fatalf("%q: %q %v", encryption, out, err)
		}
	}
}

// 上游 08b272c5「round-trips Loon gRPC」里的 VLESS:REALITY + Vision + Encryption 走 gRPC。
func TestLoonVlessGrpcVisionEncryption(t *testing.T) {
	publicKey := strings.Repeat("A", 43)
	out, err := NewLoonProducer().ProduceOne(loonVlessProxy(Proxy{
		"name": "VLESS", "network": "grpc", "tls": true, "sni": "sni.example.com", "alpn": []interface{}{"h2"}, "udp": true,
		"flow": "xtls-rprx-vision", "encryption": "mlkem768x25519plus.native.0rtt." + publicKey,
		"reality-opts": map[string]interface{}{"public-key": publicKey, "short-id": "0012"},
		"grpc-opts": map[string]interface{}{
			"grpc-service-name": "/edge,a/Bridge|BridgeMulti", "_grpc-type": "multi", "_grpc-authority": "authority.example.com",
		},
		"_loon_grpc_mux_max_streams": 16,
	}), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := `VLESS=vless,example.com,443,"` + loonTestUUID + `",transport=grpc,grpc-service-name="/edge,a/Bridge|BridgeMulti",grpc-mode=multi,grpc-mux-max-streams=16,host=authority.example.com,over-tls=true,alpn="h2",encryption-mode=native,encryption-rtt=0rtt,encryption-public-keys=` + publicKey + `,flow=xtls-rprx-vision,sni=sni.example.com,public-key="` + publicKey + `",short-id=0012,udp=true`
	if out != want {
		t.Fatalf("\n got  %s\n want %s", out, want)
	}
}
