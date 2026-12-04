package substore

import (
	"encoding/json"
	"testing"
)

// ⑪ Trojan gRPC h2c(tls: false):mihomo 过滤,带 include-unsupported-proxy 时保留 tls: false;sing-box 不开 TLS(上游 08b272c5)
func TestTrojanGrpcH2c(t *testing.T) {
	proxies := func() []Proxy {
		return []Proxy{
			{"name": "Trojan TLS", "type": "trojan", "server": "tls.example.com", "port": 443, "password": "secret",
				"network": "grpc", "grpc-opts": map[string]interface{}{"grpc-service-name": "secure"}, "sni": "sni.example.com", "tls": true},
			{"name": "Trojan h2c", "type": "trojan", "server": "h2c.example.com", "port": 8080, "password": "secret",
				"network": "grpc", "grpc-opts": map[string]interface{}{"grpc-service-name": "plain"}, "tls": false},
		}
	}

	list := clashMetaExternal(t, proxies(), false)
	if len(list) != 1 || list[0]["name"] != "Trojan TLS" || list[0]["sni"] != "sni.example.com" {
		t.Fatalf("h2c 应被过滤: %v", list)
	}
	if _, has := list[0]["tls"]; has {
		t.Errorf("TLS 的 Trojan 照旧不写 tls: %v", list[0])
	}

	list = clashMetaExternal(t, proxies(), true)
	if len(list) != 2 || list[1]["name"] != "Trojan h2c" || list[1]["tls"] != false {
		t.Fatalf("include-unsupported-proxy 时 h2c 保留 tls: false: %v", list)
	}

	out, err := NewSingboxProducer().Produce(proxies(), "external", nil)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []map[string]interface{} `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(out.(string)), &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Outbounds) != 2 {
		t.Fatalf("sing-box 两个都保留: %v", cfg.Outbounds)
	}
	secure, cleartext := cfg.Outbounds[0], cfg.Outbounds[1]
	if tls, _ := secure["tls"].(map[string]interface{}); tls["enabled"] != true || tls["server_name"] != "sni.example.com" {
		t.Errorf("TLS 的 Trojan: %v", secure)
	}
	if _, has := cleartext["tls"]; has {
		t.Errorf("h2c 不写 tls: %v", cleartext)
	}
	if tr, _ := cleartext["transport"].(map[string]interface{}); tr["type"] != "grpc" || tr["service_name"] != "plain" {
		t.Errorf("h2c 的 gRPC 传输: %v", cleartext)
	}
	// REALITY 不算 h2c
	if isTrojanGrpcH2c(Proxy{"type": "trojan", "network": "grpc", "tls": false, "reality-opts": map[string]interface{}{}}) {
		t.Error("REALITY 不是 h2c")
	}
}
