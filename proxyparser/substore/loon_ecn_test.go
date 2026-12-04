package substore

import (
	"strings"
	"testing"
)

// 上游 Sub-Store 8edb26fe「round-trips Surge ECN modes and converts them to Loon booleans」的 Loon 部分:
// Hysteria 2 的 ecn 归一成 true / false,auto 不输出;TCP 协议不写 ecn。
func TestLoonHysteria2EcnUpstream8edb26fe(t *testing.T) {
	p := NewLoonProducer()
	for _, c := range []struct {
		ecn  interface{}
		want string
	}{
		{"auto", ""},
		{"on", ",ecn=true"},
		{"off", ",ecn=false"},
		{true, ",ecn=true"},
		{false, ",ecn=false"},
		{"true", ",ecn=true"},
		{"false", ",ecn=false"},
		{"", ""},
		{nil, ""},
	} {
		quic, err := p.ProduceOne(Proxy{"type": "hysteria2", "name": "QUIC", "server": "example.com", "port": 443, "password": "secret", "ecn": c.ecn}, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.want == "" && strings.Contains(quic, ",ecn=") || c.want != "" && !strings.HasSuffix(quic, c.want) {
			t.Fatalf("ecn=%v: %s", c.ecn, quic)
		}
		tcp, err := p.ProduceOne(Proxy{"type": "ss", "name": "TCP", "server": "example.com", "port": 443, "cipher": "aes-128-gcm", "password": "secret", "ecn": c.ecn, "tfo": true}, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(tcp, ",ecn=") || !strings.Contains(tcp, ",fast-open=true") {
			t.Fatalf("ecn=%v: %s", c.ecn, tcp)
		}
	}
}
