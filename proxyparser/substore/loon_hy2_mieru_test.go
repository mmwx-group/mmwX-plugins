package substore

import (
	"encoding/base64"
	"strings"
	"testing"
)

// 上游 Sub-Store cf8c0bb9「round-trips Loon Mieru credentials and traffic patterns」的输出部分。
func TestLoonMieruTrafficPatternUpstreamCf8c0bb9(t *testing.T) {
	p := NewLoonProducer()
	got, err := p.ProduceOne(Proxy{"type": "mieru", "name": "Mieru", "server": "2001:db8::1", "port": 8443, "transport": "TCP",
		"username": " user,name ", "password": " pass,word ", "udp": true, "block-quic": "off", "traffic-pattern": "CI+/AQ==",
		"ip-version": "prefer-v4", "server-dns": []interface{}{"system", "2001:db8::53"}}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := `Mieru=mieru,[2001:db8::1],8443," user,name "," pass,word ",udp=true,block-quic=false,traffic-pattern=CI+/AQ==,ip-mode=prefer-v4,server-dns="system,2001:db8::53"`; got != want {
		t.Fatalf("\n got  %s\n want %s", got, want)
	}

	// 嵌套的 TrafficPattern 与未知字段(字段 7 是长度前缀字段,内容随意)原样保留
	nested, err := base64.StdEncoding.DecodeString("CCoQARoECAEQAyIKCAMqBjBjYjFmZioECAwQGDIECAEQcA==")
	if err != nil {
		t.Fatal(err)
	}
	pattern := base64.StdEncoding.EncodeToString(append(nested, 0x3a, 0x01, 0xff))
	got, err = p.ProduceOne(Proxy{"type": "mieru", "name": "Mieru", "server": "example.com", "port": 8443,
		"username": "user", "password": "pass", "traffic-pattern": pattern}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := `Mieru=mieru,example.com,8443,"user","pass",traffic-pattern=` + pattern; got != want {
		t.Fatalf("\n got  %s\n want %s", got, want)
	}
}

// 上游 cf8c0bb9「rejects invalid Loon Mieru traffic-pattern encodings / malformed Protobuf」:整条跳过。
func TestLoonMieruTrafficPatternRejectsInvalid(t *testing.T) {
	p := NewLoonProducer()
	produce := func(pattern interface{}) error {
		_, err := p.ProduceOne(Proxy{"type": "mieru", "name": "Mieru", "server": "example.com", "port": 8443,
			"username": "user", "password": "pass", "traffic-pattern": pattern}, "", nil)
		return err
	}
	for _, pattern := range []interface{}{"not-base64", "CI-_AQ==", "CI+/AQ", "CI+/AR==", "CI+/ AQ==", "CI+/\nAQ==", 42} {
		if err := produce(pattern); err == nil || !strings.Contains(err.Error(), "traffic-pattern must be standard Base64") {
			t.Fatalf("%v: 应报 Base64 错, 得到 %v", pattern, err)
		}
	}
	for _, c := range []struct {
		reason string
		bytes  []byte
	}{
		{"zero field number", []byte{0, 0, 0}},
		{"truncated seed", []byte{0x08, 0x80}},
		{"overflowing seed", []byte{0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02}},
		{"wrong wire type for TCPFragment", []byte{0x18, 0x01}},
		{"truncated TCPFragment", []byte{0x1a, 0x02, 0x08}},
		{"invalid tag inside TCPFragment", []byte{0x1a, 0x01, 0x00}},
		{"invalid UTF-8 in NoncePattern", []byte{0x22, 0x03, 0x2a, 0x01, 0xff}},
		{"truncated unknown fixed32 field", []byte{0x3d, 0x01}},
		{"mismatched unknown group", []byte{0x3b, 0x44}},
		{"unterminated group", []byte{0x3b}},
		{"huge length", []byte{0x3a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}},
	} {
		err := produce(base64.StdEncoding.EncodeToString(c.bytes))
		if err == nil || !strings.Contains(err.Error(), "Loon Mieru traffic-pattern Protobuf") {
			t.Fatalf("%s: 应报 Protobuf 错, 得到 %v", c.reason, err)
		}
	}
}

// 上游 cf8c0bb9「round-trips Loon Hysteria 2 Gecko and Salamander passwords」的输出部分。
func TestLoonHysteria2GeckoUpstreamCf8c0bb9(t *testing.T) {
	p := NewLoonProducer()
	const password = " key,with=comma "
	for _, obfs := range []string{"gecko", "salamander"} {
		got, err := p.ProduceOne(Proxy{"type": "hysteria2", "name": "Hy2", "server": "hy2.example.com", "port": 443,
			"password": "auth=secret", "sni": "peer.example.com", "obfs": obfs, "obfs-password": password, "udp": true}, "", nil)
		if err != nil {
			t.Fatalf("%s: %v", obfs, err)
		}
		if want := `Hy2=Hysteria2,hy2.example.com,443,"auth=secret",tls-name=peer.example.com,` + obfs + `-password="` + password + `",udp=true`; got != want {
			t.Fatalf("%s:\n got  %s\n want %s", obfs, got, want)
		}
	}

	// gecko 的密码一律加引号;salamander 没有逗号空白就不加
	for obfs, want := range map[string]string{"gecko": `,gecko-password="mask"`, "salamander": `,salamander-password=mask`} {
		got, err := p.ProduceOne(Proxy{"type": "hysteria2", "name": "Hy2", "server": "a", "port": 443, "password": "p",
			"obfs": obfs, "obfs-password": "mask"}, "", nil)
		if err != nil || !strings.Contains(got, want) {
			t.Fatalf("%s: 缺 %s: %q %v", obfs, want, got, err)
		}
	}

	// gecko 密码含双引号 / 控制字符 / 行分隔符:写 gecko-password-base64
	for _, pw := range []string{
		` 密,"码" `,
		"control" + string(rune(9)) + "chars" + string(rune(10)) + string(rune(0)),
		"line" + string(rune(0x2028)) + "sep",
		"c1" + string(rune(0x85)),
	} {
		got, err := p.ProduceOne(Proxy{"type": "hysteria2", "name": "Hy2", "server": "a", "port": 443, "password": "p",
			"obfs": "gecko", "obfs-password": pw}, "", nil)
		if err != nil {
			t.Fatalf("%q: %v", pw, err)
		}
		if want := ",gecko-password-base64=" + base64.StdEncoding.EncodeToString([]byte(pw)); !strings.Contains(got, want) || strings.Contains(got, ",gecko-password=") {
			t.Fatalf("%q: 应写 %s:\n%s", pw, want, got)
		}
	}
}

// 上游 cf8c0bb9「rejects invalid or conflicting Loon Hysteria 2 obfuscation passwords」的输出部分:
// gecko 没有密码、混淆不是 salamander / gecko、salamander 密码写不进一行,整条跳过。
func TestLoonHysteria2ObfsRejects(t *testing.T) {
	p := NewLoonProducer()
	for _, extra := range []Proxy{
		{"obfs": "gecko"},
		{"obfs": "gecko", "obfs-password": ""},
		{"obfs-password": "mask"},
		{"obfs": "other", "obfs-password": "mask"},
		{"obfs": "salamander", "obfs-password": `a"b`},
		{"obfs": "salamander", "obfs-password": "a" + string(rune(10)) + "b"},
	} {
		proxy := Proxy{"type": "hysteria2", "name": "Hy2", "server": "a", "port": 443, "password": "p"}
		for k, v := range extra {
			proxy[k] = v
		}
		if out, err := p.ProduceOne(proxy, "", nil); err == nil {
			t.Fatalf("%v 应跳过, 得到 %s", extra, out)
		}
	}
	// salamander 没有密码、混淆密码为空:照常输出,不写混淆
	for _, extra := range []Proxy{{"obfs": "salamander"}, {"obfs": "salamander", "obfs-password": ""}} {
		proxy := Proxy{"type": "hysteria2", "name": "Hy2", "server": "a", "port": 443, "password": "p"}
		for k, v := range extra {
			proxy[k] = v
		}
		if out, err := p.ProduceOne(proxy, "", nil); err != nil || strings.Contains(out, "-password=") {
			t.Fatalf("%v: %q %v", extra, out, err)
		}
	}
}
