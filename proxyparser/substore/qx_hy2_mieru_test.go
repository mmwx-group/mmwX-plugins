package substore

import (
	"strings"
	"testing"
)

// Quantumult X 1.9.0 起支持 Hysteria 2 与 Mieru(上游 Sub-Store 5c02ffc7 / d4937294 / 12968bf6),用例照上游翻过来。

func qxOne(t *testing.T, proxy Proxy) (string, error) {
	t.Helper()
	return NewQXProducer().produceOne(proxy, "", nil)
}

func TestQXHysteria2RoundTripOptions(t *testing.T) {
	base := Proxy{
		"type": "hysteria2", "name": "hy2", "server": "example.com", "port": 443, "password": "pwd",
		"tls": true, "sni": "apple.com", "skip-cert-verify": true, "udp": false,
		"ports": "443,20000-50000", "hop-interval": 30, "obfs": "salamander", "obfs-password": "obfskey", "down": "100",
	}
	want := "hysteria2=example.com:443,password=pwd,port-hopping=443,20000-50000,port-hopping-interval=30,salamander-password=obfskey,tls-host=apple.com,tls-verification=false,download-bandwidth=100,udp-relay=false,tag=hy2"
	if got, err := qxOne(t, base); err != nil || got != want {
		t.Fatalf("got %q err %v\nwant %q", got, err, want)
	}
	semi := Proxy{}
	for k, v := range base {
		semi[k] = v
	}
	semi["ports"] = "443;20000-50000"
	semi["down"] = "100 Mbps"
	if got, _ := qxOne(t, semi); got != want {
		t.Fatalf("分号分隔的跳端口与带单位的带宽:\n got %q\nwant %q", got, want)
	}
	semi["ports"], semi["hop-interval"] = " ", " "
	if got, _ := qxOne(t, semi); strings.Contains(got, ",port-hopping") {
		t.Fatalf("空的跳端口不该输出: %q", got)
	}
}

func TestQXHysteria2HopIntervalRange(t *testing.T) {
	for _, c := range []struct {
		interval any
		want     bool
	}{{1, false}, {5, true}, {3600, true}, {3601, false}, {"30", true}, {"abc", false}} {
		got, err := qxOne(t, Proxy{"type": "hysteria2", "name": "hy2", "server": "example.com", "port": 443, "password": "pwd",
			"ports": "2000-3000", "hop-interval": c.interval})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(got, ",port-hopping=2000-3000,") {
			t.Fatalf("跳端口应照常输出: %q", got)
		}
		if has := strings.Contains(got, ",port-hopping-interval="); has != c.want {
			t.Fatalf("间隔 %v:输出 %q", c.interval, got)
		}
	}
}

func TestQXHysteria2TLSPinsAndCheckURL(t *testing.T) {
	fp, pub := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	got, err := qxOne(t, Proxy{"type": "hysteria2", "name": "hy2", "server": "example.com", "port": 443, "password": "pwd",
		"sni": "peer.example.com", "tls-pubkey-sha256": pub, "tls-fingerprint": fp, "skip-cert-verify": false, "udp": true,
		"alpn": []any{"h3"}, "test-url": "https://check.example.com/ping?status=204"})
	if err != nil {
		t.Fatal(err)
	}
	want := "hysteria2=example.com:443,password=pwd,tls-host=peer.example.com,tls-pubkey-sha256=" + pub + ",tls-alpn=026833,tls-cert-sha256=" + fp +
		",tls-verification=true,udp-relay=true,server_check_url=https://check.example.com/ping?status=204,tag=hy2"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestQXHysteria2Gecko(t *testing.T) {
	got, err := qxOne(t, Proxy{"type": "hysteria2", "name": "hy2-05", "server": "example.com", "port": 443, "password": "pwd",
		"obfs": "gecko", "obfs-password": "obfskey", "sni": "apple.com", "skip-cert-verify": false, "udp": true})
	want := "hysteria2=example.com:443,password=pwd,gecko-password=obfskey,tls-host=apple.com,tls-verification=true,udp-relay=true,tag=hy2-05"
	if err != nil || got != want {
		t.Fatalf("got %q err %v\nwant %q", got, err, want)
	}
	if _, err := qxOne(t, Proxy{"type": "hysteria2", "name": "hy2", "server": "example.com", "port": 443, "password": "pwd", "obfs": "gecko"}); err == nil ||
		!strings.Contains(err.Error(), "requires gecko-password") {
		t.Fatalf("Gecko 没有密码应报错: %v", err)
	}
	if _, err := qxOne(t, Proxy{"type": "hysteria2", "name": "hy2", "server": "example.com", "port": 443, "obfs": "other", "obfs-password": "xxxx"}); err == nil {
		t.Fatal("别的混淆 QX 不支持,应报错")
	}
}

// 混淆密码按字节算至少 4:「中」是 3 字节,「中x」4 字节
func TestQXHysteria2ObfsPasswordLength(t *testing.T) {
	for _, obfs := range []string{"gecko", "salamander"} {
		for _, c := range []struct {
			pw string
			ok bool
		}{{"x", false}, {"中", false}, {"中x", true}} {
			got, err := qxOne(t, Proxy{"type": "hysteria2", "name": "hy2", "server": "example.com", "port": 443, "password": "pwd",
				"obfs": obfs, "obfs-password": c.pw})
			if c.ok != (err == nil) {
				t.Fatalf("%s %q: got %q err %v", obfs, c.pw, got, err)
			}
			if c.ok && got != "hysteria2=example.com:443,password=pwd,"+obfs+"-password=中x,tag=hy2" {
				t.Fatalf("%s: %q", obfs, got)
			}
		}
	}
}

func TestQXMieru(t *testing.T) {
	tcp := Proxy{"type": "mieru", "server": "example.com", "port": 8964, "username": "name", "password": "pwd"}
	with := func(extra Proxy) Proxy {
		p := Proxy{}
		for k, v := range tcp {
			p[k] = v
		}
		for k, v := range extra {
			p[k] = v
		}
		return p
	}
	for _, c := range []struct {
		proxy Proxy
		want  string
	}{
		{with(Proxy{"name": "mieru-plain"}), "mieru=example.com:8964,username=name,password=pwd,tag=mieru-plain"},
		{with(Proxy{"name": "mieru-relay-off", "udp": false}), "mieru=example.com:8964,username=name,password=pwd,udp-relay=false,tag=mieru-relay-off"},
		{with(Proxy{"name": "mieru-udp", "tfo": false, "udp": true, "transport": "TCP"}),
			"mieru=example.com:8964,username=name,password=pwd,fast-open=false,udp-relay=true,udp-over-tcp=true,tag=mieru-udp"},
		{with(Proxy{"name": "mieru-tls", "port": 443, "tls": true, "sni": "apple.com", "skip-cert-verify": false, "udp": false}),
			"mieru=example.com:443,username=name,password=pwd,over-tls=true,tls-verification=true,tls-host=apple.com,udp-relay=false,tag=mieru-tls"},
		{with(Proxy{"name": "mieru-reality", "port": 443, "tls": true, "sni": "apple.com", "udp": true,
			"reality-opts": map[string]any{"public-key": "pubkey", "short-id": "0123456789abcdef"}}),
			"mieru=example.com:443,username=name,password=pwd,over-tls=true,tls-host=apple.com,udp-relay=true,udp-over-tcp=true,tag=mieru-reality,reality-base64-pubkey=pubkey,reality-hex-shortid=0123456789abcdef"},
		// 妙妙屋X 下发端口范围节点时删掉了 port 只留 port-range:取第一个端口(与 Loon 一致,上游此时会输出错的端口)
		{Proxy{"type": "mieru", "name": "ranged", "server": "1.2.3.4", "port-range": "20000-20100,30000-30010", "username": "a", "password": "b"},
			"mieru=1.2.3.4:20000,username=a,password=b,tag=ranged"},
	} {
		got, err := qxOne(t, c.proxy)
		if err != nil || got != c.want {
			t.Fatalf("%v: got %q err %v\nwant %q", c.proxy["name"], got, err, c.want)
		}
	}
	// UDP 传输 QX 没有:跳过(与 Loon 一致;上游不看 transport,照写会连不上)
	if _, err := qxOne(t, with(Proxy{"name": "u", "transport": "UDP"})); err == nil {
		t.Fatal("UDP 传输的 mieru 应跳过")
	}
	if _, err := qxOne(t, Proxy{"type": "mieru", "name": "noport", "server": "1.2.3.4", "username": "a", "password": "b"}); err == nil {
		t.Fatal("没有端口应报错")
	}
}

// 整份输出:不支持的那条跳过,其余照常
func TestQXProduceHysteria2AndMieru(t *testing.T) {
	out, err := NewQXProducer().Produce([]Proxy{
		{"type": "hysteria2", "name": "hy2", "server": "a.example", "port": 443, "password": "p"},
		{"type": "mieru", "name": "m", "server": "b.example", "port": 2999, "username": "u", "password": "p", "transport": "UDP"},
		{"type": "mieru", "name": "m2", "server": "c.example", "port": 2999, "username": "u", "password": "p", "udp": true},
	}, "external", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "hysteria2=a.example:443,password=p,tag=hy2\nmieru=c.example:2999,username=u,password=p,udp-relay=true,udp-over-tcp=true,tag=m2\n"
	if out != want {
		t.Fatalf("got\n%s\nwant\n%s", out, want)
	}
}
