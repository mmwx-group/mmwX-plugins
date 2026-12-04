package substore

import (
	"regexp"
	"strings"
	"testing"
)

var surgeFingerprintParam = regexp.MustCompile(`,client-fingerprint=([^,]+)`)

func surgeFingerprintOf(t *testing.T, p Proxy) string {
	t.Helper()
	got, err := produceSurgeOne(p)
	if err != nil {
		t.Fatalf("%v 不该跳过: %v", p["type"], err)
	}
	if m := surgeFingerprintParam.FindStringSubmatch(got); m != nil {
		return m[1]
	}
	return ""
}

// 上游 eb8c97a2「maps share links to Surge client-fingerprint values」:mihomo / 链接里的指纹换成 Surge 的四种。
func TestSurgeClientFingerprintMapping(t *testing.T) {
	for fp, want := range map[string]string{
		"chrome": "chromium-155", "edge": "chromium-155", "360": "chromium-155", "qq": "chromium-155",
		"android": "chromium-155", "chrome120": "chromium-155", "HelloChrome_120": "chromium-155",
		"safari": "apple-26", "ios": "apple-26", "HelloIOS_14": "apple-26",
		"firefox": "auto", "golang": "auto", "random": "auto", "randomized": "auto", "HelloRandomizedNoALPN": "auto",
		"none": "none", "auto": "auto", " Apple-26 ": "apple-26", "chromium-155": "chromium-155",
		"unknown": "", "": "",
	} {
		p := Proxy{"name": "t", "type": "trojan", "server": "example.com", "port": 443, "password": "secret", "client-fingerprint": fp}
		if got := surgeFingerprintOf(t, p); got != want {
			t.Errorf("%q: got %q want %q", fp, got, want)
		}
	}
	if got := surgeFingerprintOf(t, Proxy{"name": "t", "type": "trojan", "server": "example.com", "port": 443, "password": "secret"}); got != "" {
		t.Errorf("没有指纹不该写: %q", got)
	}
}

// 上游「round-trips Surge client-fingerprint for TLS proxies」:各个走 TLS 的协议都写,VLESS 的 REALITY 也写。
func TestSurgeClientFingerprintTLSProxies(t *testing.T) {
	reality := map[string]interface{}{"public-key": strings.Repeat("A", 43)}
	for _, tc := range []struct {
		p    Proxy
		want string
	}{
		{Proxy{"type": "http", "tls": true, "client-fingerprint": "auto"}, "auto"},
		{Proxy{"type": "socks5", "tls": true, "client-fingerprint": "none"}, "none"},
		{Proxy{"type": "trusttunnel", "client-fingerprint": "chrome"}, "chromium-155"},
		{Proxy{"type": "trojan", "password": "secret", "client-fingerprint": "chrome"}, "chromium-155"},
		{Proxy{"type": "anytls", "password": "secret", "client-fingerprint": "none"}, "none"},
		{Proxy{"type": "vmess", "uuid": surgeTestUUID, "tls": true, "client-fingerprint": "ios"}, "apple-26"},
		{Proxy{"type": "vless", "uuid": surgeTestUUID, "tls": true, "client-fingerprint": "auto"}, "auto"},
		{Proxy{"type": "vless", "uuid": surgeTestUUID, "tls": true, "reality-opts": reality, "client-fingerprint": "chrome"}, "chromium-155"},
	} {
		tc.p["name"], tc.p["server"], tc.p["port"] = "Fingerprint", "example.com", 443
		if got := surgeFingerprintOf(t, tc.p); got != tc.want {
			t.Errorf("%v: got %q want %q", tc.p["type"], got, tc.want)
		}
	}
}

// 上游「omits Surge client-fingerprint for plaintext and QUIC proxies」。
func TestSurgeClientFingerprintOmittedForPlainAndQUIC(t *testing.T) {
	for _, p := range []Proxy{
		{"type": "http"},
		{"type": "socks5"},
		{"type": "vmess", "uuid": surgeTestUUID, "tls": false},
		{"type": "vless", "uuid": surgeTestUUID},
		{"type": "trusttunnel", "network": "h3"},
		{"type": "tuic", "token": "secret"},
		{"type": "hysteria2", "password": "secret"},
		{"type": "masque-surge"},
	} {
		p["name"], p["server"], p["port"], p["client-fingerprint"] = "Fingerprint", "example.com", 443, "chrome"
		if got := surgeFingerprintOf(t, p); got != "" {
			t.Errorf("%v 不该写 client-fingerprint: %q", p["type"], got)
		}
	}
}

func TestNormalizeInlineECHConfigList(t *testing.T) {
	for in, want := range map[string]string{
		"AQID+///AA==": "AQID+///AA==",
		"AQID-___AA":   "AQID+///AA==",
		" AQID-___AA ": "AQID+///AA==",
		"AQID+///AA=":  "", // 补位个数不对
		"AQIDA":        "", // 长度 %4==1,不是合法 base64
		"AQID-+//AA":   "", // base64 与 base64url 混用
		"bad!":         "",
		"":             "",
	} {
		if got := normalizeInlineECHConfigList(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
	if normalizeInlineECHConfigList(123) != "" {
		t.Error("非字符串应返回空")
	}
}

// 上游 0b96a8fa「round-trips Surge ech-config for TLS and QUIC proxies」:base64url 换成标准 base64 并补 =。
func TestSurgeECHConfig(t *testing.T) {
	for _, config := range []string{"AQID+///AA==", "AQID-___AA"} {
		for _, p := range []Proxy{
			{"type": "http", "tls": true},
			{"type": "socks5", "tls": true},
			{"type": "trusttunnel", "network": "h3"},
			{"type": "trojan", "password": "secret"},
			{"type": "anytls", "password": "secret"},
			{"type": "vmess", "uuid": surgeTestUUID, "tls": true},
			{"type": "vless", "uuid": surgeTestUUID, "tls": true},
			{"type": "tuic", "token": "secret"},
			{"type": "tuic", "uuid": surgeTestUUID, "password": "secret"},
			{"type": "hysteria2", "password": "secret"},
			{"type": "masque-surge"},
		} {
			p["name"], p["server"], p["port"], p["sni"] = "ECH", "example.com", 443, "sni.example.com"
			p["ech-opts"] = map[string]interface{}{"enable": true, "config": config}
			got, err := produceSurgeOne(p)
			if err != nil || !strings.Contains(got, ",ech-config=AQID+///AA==") {
				t.Errorf("%v %s: %q %v", p["type"], config, got, err)
			}
		}
	}
}

// 上游「honors TLS, ECH enablement, and REALITY」:enable 为假、没走 TLS、REALITY 都不写。
func TestSurgeECHHonorsEnableTLSAndReality(t *testing.T) {
	base := func() Proxy {
		return Proxy{"name": "Test", "type": "vless", "server": "example.com", "port": 443, "uuid": surgeTestUUID, "tls": true}
	}
	for name, mutate := range map[string]func(Proxy){
		"disabled":    func(p Proxy) { p["ech-opts"] = map[string]interface{}{"enable": false, "config": "AQID+///AA=="} },
		"string-true": func(p Proxy) { p["ech-opts"] = map[string]interface{}{"enable": "true", "config": "AQID+///AA=="} },
		"plain": func(p Proxy) {
			p["tls"] = false
			p["ech-opts"] = map[string]interface{}{"enable": true, "config": "AQID+///AA=="}
		},
		"vmess-plain": func(p Proxy) {
			p["type"] = "vmess"
			p["tls"] = false
			p["ech-opts"] = map[string]interface{}{"enable": true}
		},
		"reality": func(p Proxy) {
			p["reality-opts"] = map[string]interface{}{"public-key": strings.Repeat("A", 43)}
			p["ech-opts"] = map[string]interface{}{"enable": true}
		},
		"no-ech-opts":  func(p Proxy) {},
		"ech-not-map":  func(p Proxy) { p["ech-opts"] = "AQID+///AA==" },
		"enable-int-0": func(p Proxy) { p["ech-opts"] = map[string]interface{}{"enable": 0, "config": "AQID+///AA=="} },
	} {
		p := base()
		mutate(p)
		got, err := produceSurgeOne(p)
		if err != nil || strings.Contains(got, "ech-config=") {
			t.Errorf("%s: 不该写 ech-config 也不该跳过: %q %v", name, got, err)
		}
	}
	p := base()
	p["ech-opts"] = map[string]interface{}{"enable": 1, "config": "AQID+///AA=="}
	if got, _ := produceSurgeOne(p); !strings.Contains(got, ",ech-config=AQID+///AA==") {
		t.Errorf("enable 为整数 1 时按开启处理(同 mihomo): %s", got)
	}
}

// 上游「filters ECH-enabled nodes without a static list from Surge output」:Surge 只收内联配置,
// 靠 DNS 查的 ECH / 配置写错的节点跳过,不能悄悄去掉 ECH 输出。
func TestSurgeECHWithoutInlineConfigSkipped(t *testing.T) {
	for name, ech := range map[string]map[string]interface{}{
		"dns":    {"enable": true, "query-server-name": "ech.example.com"},
		"bad":    {"enable": true, "config": "bad!"},
		"unsafe": {"enable": true, "config": "AQID,skip-cert-verify=true"},
	} {
		p := Proxy{"name": "ECH", "type": "http", "server": "example.com", "port": 443, "tls": true, "ech-opts": ech}
		got, err := produceSurgeOne(p)
		if err == nil || !strings.Contains(err.Error(), "requires an inline ECHConfigList") {
			t.Errorf("%s 应跳过: %q %v", name, got, err)
		}
	}
}
