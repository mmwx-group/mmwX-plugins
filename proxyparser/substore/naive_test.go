package substore

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func naiveSample(extra Proxy) Proxy {
	p := Proxy{"name": "NAIVE", "type": "naive", "server": "n.example.com", "port": 443,
		"username": "u", "password": "p", "sni": "n.example.com", "udp": true, "udp-over-tcp": true}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

func produceNaiveYAML(t *testing.T, p Producer, node Proxy) map[string]any {
	t.Helper()
	out, err := p.Produce([]Proxy{node}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(fmt.Sprint(out)), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Proxies) == 0 {
		return nil
	}
	return doc.Proxies[0]
}

func TestNaiveMihomo(t *testing.T) {
	got := produceNaiveYAML(t, NewClashMetaProducer(), naiveSample(Proxy{"quic": true, "alpn": []any{"h2"}, "skip-cert-verify": true,
		"extra-headers": map[string]any{"X-B": "2", "X-A": "1", "X-Bad": "a\r\nInjected: 1"}}))
	if got["protocol"] != "quic" || got["extra-headers"] != "X-A: 1\r\nX-B: 2" || got["udp"] != true || got["udp-over-tcp"] != true || got["sni"] != "n.example.com" {
		t.Fatalf("mihomo 字段不对: %v", got)
	}
	for _, k := range []string{"quic", "alpn", "skip-cert-verify", "tls"} {
		if _, ok := got[k]; ok {
			t.Errorf("不该带 %s: %v", k, got)
		}
	}
	if got := produceNaiveYAML(t, NewClashMetaProducer(), naiveSample(Proxy{"protocol": "h9"})); got != nil {
		t.Fatalf("不认识的 protocol 应跳过: %v", got)
	}
}

func TestNaiveStash(t *testing.T) {
	got := produceNaiveYAML(t, NewStashProducer(), naiveSample(Proxy{"protocol": "https", "extra-headers": "X-A: 1\r\nX-B: b:c"}))
	h, _ := got["extra-headers"].(map[string]any)
	if got["quic"] != false || fmt.Sprint(h["X-B"]) != "b:c" || got["udp-over-tcp"] != true {
		t.Fatalf("Stash 字段不对: %v", got)
	}
	if _, ok := got["protocol"]; ok {
		t.Errorf("Stash 不认 protocol: %v", got)
	}
	if got := produceNaiveYAML(t, NewStashProducer(), naiveSample(Proxy{"protocol": "http"})); got != nil {
		t.Fatalf("Stash 不支持明文 http: %v", got)
	}
}

// sing-box 的 naive 出站遇到多余的 TLS 字段整份配置起不来。
func TestNaiveSingbox(t *testing.T) {
	out, err := NewSingboxProducer().Produce([]Proxy{naiveSample(Proxy{"alpn": []any{"h2"}, "client-fingerprint": "chrome",
		"skip-cert-verify": true, "disable-sni": true, "_fragment": true, "smux": map[string]any{"enabled": true, "protocol": "h2mux"}})}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(fmt.Sprint(out)), &doc); err != nil || len(doc.Outbounds) == 0 {
		t.Fatalf("输出不对: %v %v", err, out)
	}
	ob := doc.Outbounds[0]
	tls, _ := ob["tls"].(map[string]any)
	if len(tls) != 2 || tls["enabled"] != true || tls["server_name"] != "n.example.com" {
		t.Errorf("tls 只该有 enabled / server_name: %v", tls)
	}
	if _, ok := ob["multiplex"]; ok {
		t.Errorf("naive 没有 multiplex: %v", ob)
	}
	if ob["type"] != "naive" || ob["username"] != "u" || ob["password"] != "p" || ob["udp_over_tcp"] == nil {
		t.Errorf("出站字段不对: %v", ob)
	}
}

func TestNaiveURI(t *testing.T) {
	out, err := NewURIProducer().Produce([]Proxy{naiveSample(nil)}, "", nil)
	if err != nil || !strings.Contains(decodeAll(fmt.Sprint(out)), "naive://u:p@n.example.com:443/?") {
		t.Fatalf("应导出 naive:// 链接: %v %v", err, out)
	}
}
