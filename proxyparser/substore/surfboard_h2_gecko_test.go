package substore

import (
	"strings"
	"testing"
)

// 上游 bf6e39a0「round-trips Surfboard HTTP/2 CONNECT options」:用户名 / 密码 / 请求头 / underlying-proxy
// 加引号转义,多个证书指纹加引号,关掉 SNI 写 sni="off"。
func TestSurfboardH2Connect(t *testing.T) {
	fingerprints := strings.Repeat("a", 64) + "," + strings.Repeat("b", 64)
	got, err := NewSurfboardProducer().produceSingle(Proxy{
		"name": "Surfboard H2", "type": "h2-connect", "server": "h2.example.com", "port": 443,
		"username": "proxy,user", "password": "pass,word",
		"headers":     map[string]interface{}{"X-Padding": "<random-string(16-32)>", "X-Client": `O'Reilly,"agent"\path`},
		"max-streams": 4, "tls-fingerprint": fingerprints, "disable-sni": true, "sni": "h2.example.com",
		"skip-cert-verify": false, "udp": true, "block-quic": "on", "underlying-proxy": "Entry Group",
	})
	want := `Surfboard H2=h2-connect,h2.example.com,443,username="proxy,user",password="pass,word",` +
		`headers="X-Client:O'Reilly,\"agent\"\\path;X-Padding:<random-string(16-32)>",max-streams=4,` +
		`server-cert-fingerprint-sha256="` + fingerprints + `",sni="off",skip-cert-verify=false,udp-relay=true,` +
		`block-quic=on,underlying-proxy="Entry Group"`
	if err != nil || got != want {
		t.Fatalf("\n got  %s (%v)\n want %s", got, err, want)
	}

	// 没开 UDP、没写 block-quic 时都不写;block-quic 只认 auto / on / off
	got, err = NewSurfboardProducer().produceSingle(Proxy{"name": "Plain", "type": "h2-connect", "server": "h2.example.com", "port": 443,
		"sni": "h2.example.com", "block-quic": "always"})
	if want := `Plain=h2-connect,h2.example.com,443,sni="h2.example.com"`; err != nil || got != want {
		t.Fatalf("\n got  %s (%v)\n want %s", got, err, want)
	}
}

// 上游「validates Surfboard HTTP/2 CONNECT header names as HTTP tokens」「rejects forbidden controls」,
// 外加只给用户名或只给密码、带插件、max-streams 不是正整数。
func TestSurfboardH2ConnectRejects(t *testing.T) {
	base := func(extra Proxy) Proxy {
		p := Proxy{"name": "H2", "type": "h2-connect", "server": "h2.example.com", "port": 443}
		for k, v := range extra {
			p[k] = v
		}
		return p
	}
	validName := "X!#$%&'*+-.^_`|~09"
	if got, err := NewSurfboardProducer().produceSingle(base(Proxy{"headers": map[string]interface{}{validName: "a\tb"}})); err != nil ||
		!strings.Contains(got, `,headers="`+validName+":a\tb\"") {
		t.Fatalf("合法的请求头名 / 值里的制表符应照写: %q %v", got, err)
	}
	cases := map[string]Proxy{
		"only-username": {"username": "u"},
		"plugin":        {"plugin": "shadow-tls"},
		"max-streams-0": {"max-streams": 0},
		"max-streams-x": {"max-streams": "4abc"},
		"max-streams-f": {"max-streams": 1.5},
	}
	for _, name := range []string{"X@Client", "X/Client", "X Client", "Xé", ""} {
		cases["name "+name] = Proxy{"headers": map[string]interface{}{name: "value"}}
	}
	for _, v := range []string{"a\x00b", "a\x1fb", "a\x7fb", "a\rb", "a\nb", "a;b"} {
		cases["value "+v] = Proxy{"headers": map[string]interface{}{"X-Test": v}}
	}
	for name, extra := range cases {
		if got, err := NewSurfboardProducer().produceSingle(base(extra)); err == nil {
			t.Errorf("%q 应跳过,实际 %s", name, got)
		}
	}
	if got, err := NewSurfboardProducer().produceSingle(base(Proxy{"max-streams": "8"})); err != nil || !strings.Contains(got, ",max-streams=8") {
		t.Errorf("字符串 max-streams: %q %v", got, err)
	}
}

// 上游「round-trips Surfboard and Surge Hysteria2 obfs passwords」的 Surfboard 一半:gecko 也收,密码转义。
func TestSurfboardHysteria2GeckoAndEscapedPassword(t *testing.T) {
	for _, obfs := range []string{"salamander", "gecko"} {
		got, err := NewSurfboardProducer().produceSingle(Proxy{"name": "Hysteria2 Obfs", "type": "hysteria2", "server": "hy2.example.com",
			"port": 443, "password": "secret", "obfs": obfs, "obfs-password": `part1,part2"part3\part4`, "sni": "peer.example.com"})
		want := `Hysteria2 Obfs=hysteria2,hy2.example.com,443,password="secret",` + obfs + `-password="part1,part2\"part3\\part4",sni="peer.example.com"`
		if err != nil || got != want {
			t.Errorf("\n got  %s (%v)\n want %s", got, err, want)
		}
	}
	// 只写了混淆方式没写密码:不写密码那项,也不跳过
	if got, err := NewSurfboardProducer().produceSingle(Proxy{"name": "h", "type": "hysteria2", "server": "a.com", "port": 443, "obfs": "gecko"}); err != nil || strings.Contains(got, "-password=") {
		t.Errorf("got %q %v", got, err)
	}
}

// 上游「outputs the documented Surfboard VMess encrypt methods」。
// 与上游不同:none / zero 不丢节点,同 Surge 一样不写 encrypt-method。
func TestSurfboardVMessEncryptMethod(t *testing.T) {
	for cipher, param := range map[interface{}]string{
		"aes-128-gcm":            ",encrypt-method=aes-128-gcm",
		"chacha20-poly1305":      ",encrypt-method=chacha20-ietf-poly1305",
		"chacha20-ietf-poly1305": ",encrypt-method=chacha20-ietf-poly1305",
		"auto":                   "",
		nil:                      "",
		"none":                   "",
		"zero":                   "",
	} {
		p := Proxy{"name": "Surfboard VMess", "type": "vmess", "server": "vmess.example.com", "port": 443, "uuid": surgeTestUUID, "alterId": 0}
		if cipher != nil {
			p["cipher"] = cipher
		}
		got, err := NewSurfboardProducer().produceSingle(p)
		if want := "Surfboard VMess=vmess,vmess.example.com,443,username=" + surgeTestUUID + param + ",vmess-aead=true"; err != nil || got != want {
			t.Errorf("cipher %v:\n got  %s (%v)\n want %s", cipher, got, err, want)
		}
	}
}

// SNI 加引号时转义 " 和 \;单个证书指纹不加引号。
func TestSurfboardTLSParamsQuoting(t *testing.T) {
	got, err := NewSurfboardProducer().produceSingle(Proxy{"name": "t", "type": "trojan", "server": "a.com", "port": 443, "password": "p",
		"sni": `a"b\c`, "tls-fingerprint": "SHA256:FINGERPRINT"})
	if err != nil || !strings.Contains(got, `,server-cert-fingerprint-sha256=SHA256:FINGERPRINT,sni="a\"b\\c"`) {
		t.Fatalf("got %q %v", got, err)
	}
}
