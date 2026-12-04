package substore

import (
	"strings"
	"testing"
)

// 上游 d0bf093c「round-trips documented Surge common policy parameters」:
// 各协议写同一套参数,带逗号的值加引号,数字 / 小数照原样写,dns-follow-interface 也写。
func TestSurgeCommonPolicyParameters(t *testing.T) {
	testURL := "https://check.example.com/status?list=one,port-hopping=3000"
	params := func() Proxy {
		return Proxy{
			"interface-name": "en1", "allow-other-interface": false, "dns-follow-interface": true,
			"no-error-alert": "false", "ip-version": "prefer-v6", "hybrid": "off", "tfo": false,
			"tos": 136, "ecn": "auto", "block-quic": "adaptive", "test-url": testURL,
			"test-timeout": 0.75, "test-udp": "check.example.com@192.0.2.53", "underlying-proxy": "Entry Group",
		}
	}
	for _, base := range []Proxy{
		{"type": "ss", "cipher": "aes-128-gcm", "password": "secret"},
		{"type": "socks5"},
		{"type": "socks5", "tls": true},
		{"type": "vless", "uuid": surgeTestUUID},
		{"type": "hysteria2", "password": "secret"},
		{"type": "trojan", "password": "secret"},
		{"type": "snell", "psk": "secret", "version": 4},
	} {
		p := params()
		for k, v := range base {
			p[k] = v
		}
		p["name"], p["server"], p["port"] = "Proxy", "example.com", 443
		got, err := produceSurgeOne(p)
		if err != nil {
			t.Fatalf("%v: %v", base["type"], err)
		}
		for _, want := range []string{
			",interface=en1", ",allow-other-interface=false", ",dns-follow-interface=true", ",no-error-alert=false",
			",ip-version=prefer-v6", ",hybrid=off", ",tfo=false", ",tos=136", ",ecn=auto", ",block-quic=adaptive",
			`,test-url="` + testURL + `"`, ",test-timeout=0.75", ",test-udp=check.example.com@192.0.2.53",
			",underlying-proxy=Entry Group",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("%v 缺 %s: %s", base["type"], want, got)
			}
		}
		if strings.Count(got, ",tfo=") != 1 || strings.Count(got, ",ecn=") != 1 {
			t.Errorf("%v tfo / ecn 只能写一次: %s", base["type"], got)
		}
	}
}

// interface 与 interface-name 同时在时只写一个(interface 优先);tfo 没写时回退读 fast-open。
func TestSurgeInterfaceOnceAndTFOFallback(t *testing.T) {
	got, err := produceSurgeOne(Proxy{"name": "t", "type": "trojan", "server": "a.com", "port": 443, "password": "p",
		"interface": "en0", "interface-name": "en1", "fast-open": true})
	if err != nil || strings.Count(got, ",interface=") != 1 || !strings.Contains(got, ",interface=en0") || !strings.Contains(got, ",tfo=true") {
		t.Fatalf("got %q %v", got, err)
	}
	// 显式 tfo 优先于 fast-open
	got, _ = produceSurgeOne(Proxy{"name": "t", "type": "trojan", "server": "a.com", "port": 443, "password": "p", "tfo": false, "fast-open": true})
	if !strings.Contains(got, ",tfo=false") || strings.Count(got, ",tfo=") != 1 {
		t.Fatalf("tfo 优先: %s", got)
	}
}

// 上游「applies Surge common parameters to Direct aliases」:direct 不写 no-error-alert / ecn / underlying-proxy。
func TestSurgeDirectPolicyParameters(t *testing.T) {
	got, err := produceSurgeOne(Proxy{"name": "Alias", "type": "direct", "interface-name": "en1", "dns-follow-interface": false,
		"test-url": "https://check.example.com", "no-error-alert": true, "ecn": true, "underlying-proxy": "Entry"})
	want := "Alias=direct,test-url=https://check.example.com,interface=en1,dns-follow-interface=false"
	if err != nil || got != want {
		t.Fatalf("\n got  %s (%v)\n want %s", got, err, want)
	}
}

// 上游「round-trips supported Surge WireGuard policy parameters」:WireGuard 不写 interface 系三项,其余照写。
func TestSurgeWireGuardPolicyParameters(t *testing.T) {
	got, err := produceSurgeOne(Proxy{"name": "WG", "type": "wireguard-surge", "section-name": "office", "underlying-proxy": "Entry",
		"ip-version": "dual", "no-error-alert": "true", "test-url": "http://10.0.0.1/check?a=b", "test-timeout": 8,
		"test-udp": "example.com@10.0.0.1", "hybrid": "on", "tos": "0x88", "tfo": false, "block-quic": "adaptive", "ecn": false,
		"interface-name": "en1", "allow-other-interface": true, "dns-follow-interface": true})
	want := "WG=wireguard,section-name=office,ip-version=dual,no-error-alert=true,tfo=false," +
		"test-url=http://10.0.0.1/check?a=b,test-timeout=8,test-udp=example.com@10.0.0.1," +
		"hybrid=on,tos=0x88,block-quic=adaptive,ecn=false,underlying-proxy=Entry"
	if err != nil || got != want {
		t.Fatalf("\n got  %s (%v)\n want %s", got, err, want)
	}
}

// 上游 8edb26fe:ecn 所有协议都写(原来只有 TUIC / HY2),TUIC 也不再在末尾单独写一遍。
func TestSurgeECNForAllProtocols(t *testing.T) {
	for _, p := range []Proxy{
		{"type": "ss", "cipher": "aes-128-gcm", "password": "secret"},
		{"type": "vmess", "uuid": surgeTestUUID},
		{"type": "anytls", "password": "secret"},
		{"type": "tuic", "uuid": surgeTestUUID, "password": "secret"},
		{"type": "hysteria2", "password": "secret"},
		{"type": "ssh", "username": "u", "password": "p"},
	} {
		for _, ecn := range []interface{}{"auto", "on", "off", true, false} {
			p["name"], p["server"], p["port"], p["ecn"] = "ECN", "example.com", 443, ecn
			got, err := produceSurgeOne(p)
			if err != nil || strings.Count(got, ",ecn=") != 1 || !strings.Contains(got, ",ecn="+surgeParamText(ecn)) {
				t.Errorf("%v ecn=%v: %q %v", p["type"], ecn, got, err)
			}
		}
	}
}

// 上游「rejects Surge port hopping with an underlying proxy and out-of-range TOS」。
func TestSurgePortHoppingWithUnderlyingAndTOSRejected(t *testing.T) {
	for _, p := range []Proxy{
		{"type": "hysteria2", "password": "secret"},
		{"type": "tuic", "uuid": surgeTestUUID, "password": "secret"},
		{"type": "masque-surge", "password": "secret"},
	} {
		p["name"], p["server"], p["port"] = "Hop", "example.com", 443
		p["ports"], p["underlying-proxy"] = "443,2000-2005", "Entry"
		_, err := produceSurgeOne(p)
		if err == nil || !strings.Contains(err.Error(), "port-hopping cannot be combined with underlying-proxy") {
			t.Errorf("%v 应跳过: %v", p["type"], err)
		}
		// 去掉 underlying-proxy 就能写
		delete(p, "underlying-proxy")
		if got, err := produceSurgeOne(p); err != nil || !strings.Contains(got, `,port-hopping="443;2000-2005"`) {
			t.Errorf("%v: %q %v", p["type"], got, err)
		}
	}

	for tos, ok := range map[interface{}]bool{
		0: true, 255: true, "0x88": true, `"0xff"`: true, "136": true,
		256: false, "0x100": false, -1: false, "abc": false, 1.5: false, "": false,
	} {
		_, err := produceSurgeOne(Proxy{"name": "TOS", "type": "ss", "server": "example.com", "port": 443,
			"cipher": "aes-128-gcm", "password": "secret", "tos": tos})
		if (err == nil) != ok {
			t.Errorf("tos %#v: err %v,期望通过 %v", tos, err, ok)
		}
		if err != nil && !strings.Contains(err.Error(), "tos must be an integer between 0 and 255") {
			t.Errorf("tos %#v 报错信息不对: %v", tos, err)
		}
	}
}

// dialer-proxy 会被写成 underlying-proxy:带端口跳跃的节点同样不能配,整条跳过;不带端口跳跃照常写。
func TestSurgeDialerProxyWithPortHoppingSkipped(t *testing.T) {
	out, err := NewSurgeProducer().Produce([]Proxy{
		{"name": "Entry", "type": "trojan", "server": "a.com", "port": 443, "password": "p"},
		{"name": "Hop", "type": "hysteria2", "server": "b.com", "port": 443, "password": "p", "ports": "2000-3000", "dialer-proxy": "Entry"},
		{"name": "Land", "type": "hysteria2", "server": "c.com", "port": 443, "password": "p", "dialer-proxy": "Entry"},
	}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := out.(string)
	if strings.Contains(s, "Hop=") || !strings.Contains(s, "Land=hysteria2,c.com,443") || !strings.Contains(s, ", underlying-proxy=Entry") {
		t.Fatalf("got:\n%s", s)
	}
}

// 上游「does not emit empty Surge port hopping fields」;hop-interval 是数字时原来写成 %!s(int=30)。
func TestSurgePortHoppingFields(t *testing.T) {
	got, err := produceSurgeOne(Proxy{"name": "h", "type": "hysteria2", "server": "a.com", "port": 443, "password": "p",
		"ports": "", "hop-interval": "   "})
	if err != nil || strings.Contains(got, "port-hopping") {
		t.Fatalf("空值不该写: %q %v", got, err)
	}
	got, err = produceSurgeOne(Proxy{"name": "h", "type": "tuic", "server": "a.com", "port": 443, "uuid": surgeTestUUID,
		"password": "p", "ports": "1234,5000-6000", "hop-interval": 30})
	if err != nil || !strings.Contains(got, `,port-hopping="1234;5000-6000",port-hopping-interval=30`) {
		t.Fatalf("got %q %v", got, err)
	}
}

// SOCKS5 原来手抄了一份参数且不写 tfo;现在与其它协议共用(上游 d0bf093c),udp-relay 照写。
func TestSurgeSOCKS5UsesCommonParameters(t *testing.T) {
	got, err := produceSurgeOne(Proxy{"name": "s", "type": "socks5", "server": "a.com", "port": 1080,
		"udp": true, "tfo": true, "dns-follow-interface": true})
	want := "s=socks5,a.com,1080,tfo=true,udp-relay=true,dns-follow-interface=true"
	if err != nil || got != want {
		t.Fatalf("\n got  %s (%v)\n want %s", got, err, want)
	}
}

// 上游 091e6f8d:TrustTunnel 的 client-random-auth-key 只能是十六进制串。
func TestSurgeTrustTunnelClientRandomAuthKey(t *testing.T) {
	base := func(key interface{}) Proxy {
		return Proxy{"name": "TT", "type": "trusttunnel", "server": "a.com", "port": 443, "username": "u", "password": "p",
			"client-random-auth-key": key}
	}
	for key, want := range map[string]string{"0123abcdEF": "0123abcdEF", `"abcd"`: "abcd"} {
		got, err := produceSurgeOne(base(key))
		if err != nil || !strings.HasSuffix(got, `,password="p",client-random-auth-key=`+want) {
			t.Errorf("%q: %q %v", key, got, err)
		}
	}
	for _, bad := range []interface{}{"xyz", "", 1234} {
		if got, err := produceSurgeOne(base(bad)); err == nil {
			t.Errorf("%#v 应跳过: %s", bad, got)
		}
	}
}

// 上游 bf6e39a0「round-trips Surfboard and Surge Hysteria2 obfs passwords」的 Surge 一半:密码里的 " 和 \ 转义。
func TestSurgeHysteria2ObfsPasswordEscaped(t *testing.T) {
	for _, obfs := range []string{"salamander", "gecko"} {
		got, err := produceSurgeOne(Proxy{"name": "Hysteria2 Obfs", "type": "hysteria2", "server": "hy2.example.com", "port": 443,
			"password": "secret", "obfs": obfs, "obfs-password": `part1,part2"part3\part4`, "sni": "peer.example.com"})
		want := `Hysteria2 Obfs=hysteria2,hy2.example.com,443,password="secret",` + obfs + `-password="part1,part2\"part3\\part4",sni=peer.example.com`
		if err != nil || got != want {
			t.Errorf("\n got  %s (%v)\n want %s", got, err, want)
		}
	}
}
