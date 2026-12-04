package proxyparser

import (
	"strings"
	"testing"

	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

// 不带 flow 的 vless:// 链接解析出 flow:"",Loon 从前按「存在」判断 flow,整条报 VLESS flow() is not supported 被丢。
func TestLoonVlessEmptyFlowKept(t *testing.T) {
	node, err := Parse("vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls&type=ws&path=%2Fws&sni=a.example#V")
	if err != nil {
		t.Fatal(err)
	}
	got, err := substore.NewLoonProducer().ProduceOne(substore.Proxy(node), "", nil)
	if err != nil || !strings.HasPrefix(got, `V=vless,a.example,443,"11111111-2222-3333-4444-555555555555"`) || !strings.Contains(got, "transport=ws") {
		t.Fatalf("不带 flow 的 VLESS 应照常输出: %q err %v", got, err)
	}
	node["flow"] = "xtls-rprx-direct"
	if _, err := substore.NewLoonProducer().ProduceOne(substore.Proxy(node), "", nil); err == nil {
		t.Fatal("真不支持的 flow 仍应跳过")
	}
}

// Surge 不支持 gRPC 等传输:VMess / Trojan 从前忽略这个错误,当成 TCP 输出(导得进去却连不上),现在整条跳过。
func TestSurgeUnsupportedTransportSkipped(t *testing.T) {
	out, err := substore.NewSurgeProducer().Produce([]substore.Proxy{
		{"type": "vmess", "name": "vm-grpc", "server": "a.example", "port": 443, "uuid": "11111111-2222-3333-4444-555555555555",
			"alterId": 0, "cipher": "auto", "tls": true, "network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "svc"}},
		{"type": "trojan", "name": "tj-grpc", "server": "a.example", "port": 443, "password": "p", "network": "grpc"},
		{"type": "trojan", "name": "tj-ws", "server": "a.example", "port": 443, "password": "p", "network": "ws", "ws-opts": map[string]any{"path": "/w"}},
		{"type": "vmess", "name": "vm-tcp", "server": "a.example", "port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "alterId": 0, "cipher": "auto"},
	}, "external", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := out.(string)
	if strings.Contains(s, "vm-grpc") || strings.Contains(s, "tj-grpc") {
		t.Fatalf("gRPC 节点应跳过:\n%s", s)
	}
	if !strings.Contains(s, "tj-ws=trojan") || !strings.Contains(s, "ws=true,ws-path=/w") || !strings.Contains(s, "vm-tcp=vmess") {
		t.Fatalf("ws / tcp 节点应照常输出:\n%s", s)
	}
}
