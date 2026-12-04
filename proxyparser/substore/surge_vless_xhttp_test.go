package substore

import (
	"strings"
	"testing"
)

const surgeTestUUID = "4d3b5b46-36e4-4f1c-9d07-1c3b1d0f6a2e"

// produceSurgeOne 单个节点的 Surge 行;被跳过时返回错误。打开 VLESS 开关。
func produceSurgeOne(proxy Proxy) (string, error) {
	return NewSurgeProducer().ProduceOne(proxy, "", &ProduceOptions{SurgeVLESS: true})
}

// 上游 2e7a63c6:VMess / Trojan / VLESS 的 HTTPUpgrade 写成 ws=true,ws-http-upgrade=true。
func TestSurgeHTTPUpgradeForVMessTrojanVLESS(t *testing.T) {
	wsOpts := func() map[string]interface{} {
		return map[string]interface{}{
			"v2ray-http-upgrade": true, "path": "/upgrade?x=1",
			"headers": map[string]interface{}{"Host": "cdn.example.com"},
		}
	}
	for _, p := range []Proxy{
		{"name": "Upgrade", "type": "vmess", "server": "example.com", "port": 443, "uuid": surgeTestUUID, "aead": true, "tls": true, "network": "ws", "ws-opts": wsOpts()},
		{"name": "Upgrade", "type": "trojan", "server": "example.com", "port": 443, "password": "test-password", "tls": true, "network": "ws", "ws-opts": wsOpts()},
		{"name": "Upgrade", "type": "vless", "server": "example.com", "port": 443, "uuid": surgeTestUUID, "tls": true, "network": "ws", "ws-opts": wsOpts()},
	} {
		got, err := produceSurgeOne(p)
		if err != nil {
			t.Fatalf("%s 不该被跳过: %v", p["type"], err)
		}
		if !strings.Contains(got, `,ws=true,ws-http-upgrade=true,ws-path=/upgrade?x=1,ws-headers=Host:"cdn.example.com"`) {
			t.Errorf("%s 应写 ws-http-upgrade=true: %s", p["type"], got)
		}
	}
}

// 没开 HTTPUpgrade 的 ws 不写这个参数;VMess / Trojan / VLESS 以外的协议带 HTTPUpgrade 仍然跳过。
func TestSurgeHTTPUpgradeOnlyWhenEnabled(t *testing.T) {
	got, err := produceSurgeOne(Proxy{"name": "ws", "type": "vless", "server": "example.com", "port": 443, "uuid": surgeTestUUID,
		"network": "ws", "ws-opts": map[string]interface{}{"path": "/", "v2ray-http-upgrade": false}})
	if err != nil || strings.Contains(got, "ws-http-upgrade=") {
		t.Fatalf("没开 HTTPUpgrade 不该写: %q %v", got, err)
	}
	if _, err := produceSurgeOne(Proxy{"name": "s5", "type": "socks5", "server": "example.com", "port": 443,
		"network": "ws", "ws-opts": map[string]interface{}{"v2ray-http-upgrade": true}}); err == nil {
		t.Fatal("SOCKS5 带 HTTPUpgrade 应跳过")
	}
}

func surgeXHTTPProxy(opts map[string]interface{}) Proxy {
	return Proxy{"name": "XHTTP", "type": "vless", "server": "example.com", "port": 443, "uuid": surgeTestUUID,
		"tls": true, "sni": "example.com", "network": "xhttp", "xhttp-opts": opts}
}

// 上游 d9896398「round-trips Surge VLESS XHTTP modes」。
func TestSurgeVLESSXHTTPModes(t *testing.T) {
	prefix := "XHTTP=vless,example.com,443,username=" + surgeTestUUID + ",xhttp=true,xhttp-path=/path,xhttp-host=cdn.example.com"
	for _, mode := range []string{"", "auto", "packet-up", "stream-up", "stream-one"} {
		opts := map[string]interface{}{"path": "/path", "host": "cdn.example.com", "headers": map[string]string{"Host": "cdn.example.com"}}
		want := prefix
		if mode != "" {
			opts["mode"] = mode
			want += ",xhttp-mode=" + mode
		}
		want += ",tls=true,sni=example.com"
		got, err := produceSurgeOne(surgeXHTTPProxy(opts))
		if err != nil || got != want {
			t.Errorf("mode %q:\n got  %s (%v)\n want %s", mode, got, err, want)
		}
	}
}

// 上游「produces Surge VLESS XHTTP from a share link without a mode」:path 里有逗号要加引号,
// host 只在 headers 里时从 headers 取。
func TestSurgeVLESSXHTTPQuotesAndHostFromHeaders(t *testing.T) {
	got, err := produceSurgeOne(surgeXHTTPProxy(map[string]interface{}{
		"path": "/path?a=1,2", "headers": map[string]string{"Host": "cdn.example.com"},
	}))
	if err != nil || !strings.Contains(got, `,xhttp=true,xhttp-path="/path?a=1,2",xhttp-host=cdn.example.com,tls=true`) {
		t.Fatalf("got %q %v", got, err)
	}
	if strings.Contains(got, "xhttp-headers") {
		t.Fatalf("Host 已单独写,不该再进 xhttp-headers: %s", got)
	}
}

// 上游 a032bc1e「round-trips the documented Surge VLESS XHTTP options」:28 项映射逐个对上。
func TestSurgeVLESSXHTTPDocumentedOptions(t *testing.T) {
	got, err := produceSurgeOne(surgeXHTTPProxy(map[string]interface{}{
		"path": "/edge", "host": "cdn.example.com", "mode": "packet-up",
		"headers":                  map[string]interface{}{"User-Agent": "firefox", "X-Test": "a,b|c:d", "hOsT": "ignored.example.com"},
		"x-padding-bytes":          "64-128",
		"x-padding-obfs-mode":      true,
		"x-padding-key":            "padding",
		"x-padding-header":         "X-Padding",
		"x-padding-placement":      "queryInHeader",
		"x-padding-method":         "tokenish",
		"uplink-http-method":       "PUT",
		"session-placement":        "header",
		"session-key":              "X-Session",
		"session-table":            "Base62",
		"session-length":           "16",
		"seq-placement":            "header",
		"seq-key":                  "X-Seq",
		"uplink-data-placement":    "header",
		"uplink-data-key":          "X-Chunk",
		"uplink-chunk-size":        1024,
		"no-grpc-header":           true,
		"sc-max-each-post-bytes":   "10000-20000",
		"sc-min-posts-interval-ms": 25,
		"reuse-settings": map[string]interface{}{
			"max-concurrency": "8-16", "max-connections": "0", "c-max-reuse-times": "10",
			"h-max-request-times": "600-900", "h-max-reusable-secs": "1800-3000", "h-keep-alive-period": -1,
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	params := strings.Split(got, ",")
	has := func(p string) bool {
		for _, x := range params {
			if x == p {
				return true
			}
		}
		return false
	}
	for _, want := range []string{
		"xhttp=true", "xhttp-path=/edge", "xhttp-host=cdn.example.com", "xhttp-mode=packet-up",
		"xhttp-padding-bytes=64-128", "xhttp-padding-obfs=true", "xhttp-padding-key=padding",
		"xhttp-padding-header=X-Padding", "xhttp-padding-placement=queryInHeader", "xhttp-padding-method=tokenish",
		"xhttp-uplink-method=PUT", "xhttp-session-placement=header", "xhttp-session-key=X-Session",
		"xhttp-session-table=Base62", "xhttp-session-length=16", "xhttp-seq-placement=header", "xhttp-seq-key=X-Seq",
		"xhttp-uplink-data-placement=header", "xhttp-uplink-data-key=X-Chunk", "xhttp-uplink-chunk-size=1024",
		"xhttp-no-grpc-header=true", "xhttp-max-each-post-bytes=10000-20000", "xhttp-min-posts-interval=25",
		"xhttp-xmux-max-concurrency=8-16", "xhttp-xmux-max-connections=0", "xhttp-xmux-max-reuse-times=10",
		"xhttp-xmux-max-request-times=600-900", "xhttp-xmux-max-reusable-secs=1800-3000", "xhttp-xmux-keep-alive=-1",
	} {
		if !has(want) {
			t.Errorf("缺 %s: %s", want, got)
		}
	}
	if !strings.Contains(got, `,xhttp-headers="User-Agent:"firefox"|X-Test:"a,b|c:d""`) {
		t.Errorf("xhttp-headers 不对: %s", got)
	}
	if strings.Contains(got, "ignored.example.com") {
		t.Errorf("xhttp-opts.host 优先,headers 里的 Host 不该输出: %s", got)
	}
}

// 上游「preserves explicit false, zero and empty Surge VLESS XHTTP options」。
func TestSurgeVLESSXHTTPKeepsFalseZeroEmpty(t *testing.T) {
	got, err := produceSurgeOne(surgeXHTTPProxy(map[string]interface{}{
		"x-padding-obfs-mode": false, "session-table": "", "no-grpc-header": false,
		"sc-max-each-post-bytes": 10000, "reuse-settings": map[string]interface{}{"h-keep-alive-period": 0},
	}))
	want := `xhttp-padding-obfs=false,xhttp-session-table="",xhttp-no-grpc-header=false,xhttp-max-each-post-bytes=10000,xhttp-xmux-keep-alive=0`
	if err != nil || !strings.Contains(got, want) {
		t.Fatalf("got %q %v", got, err)
	}
}

// 带独立下行(download-settings)的 XHTTP 一条 Surge 策略写不出来;取值里有引号 / 换行、请求头名里有分隔符的也跳过。
func TestSurgeVLESSXHTTPSkipsUnrepresentable(t *testing.T) {
	for name, opts := range map[string]map[string]interface{}{
		"download-settings": {"mode": "stream-up", "download-settings": map[string]interface{}{"server": "download.example.com"}},
		"quote-in-path":     {"path": `/a"b`},
		"newline-in-host":   {"host": "a\nb"},
		"bad-header-name":   {"headers": map[string]interface{}{"X:Bad": "v"}},
		"newline-in-header": {"headers": map[string]interface{}{"X-Ok": "a\r\nb"}},
	} {
		if got, err := produceSurgeOne(surgeXHTTPProxy(opts)); err == nil {
			t.Errorf("%s 应跳过,实际 %s", name, got)
		}
	}
}

// 上游 d9896398:VLESS Encryption 写 encryption=,配 XHTTP 也行;none 等于不加密,不写。
func TestSurgeVLESSEncryption(t *testing.T) {
	enc := "mlkem768x25519plus.native.0rtt.100-111-1111.75-0-111.50-0-3333." + strings.Repeat("Ab9_", 394) + "a-A"
	p := surgeXHTTPProxy(map[string]interface{}{"path": "/path", "host": "host.com", "mode": "stream-one"})
	p["encryption"] = enc
	got, err := produceSurgeOne(p)
	if err != nil || !strings.Contains(got, ",encryption="+enc+",") || !strings.Contains(got, ",xhttp-mode=stream-one,tls=true") {
		t.Fatalf("got %q %v", got, err)
	}

	plain := Proxy{"name": "v", "type": "vless", "server": "a.com", "port": 443, "uuid": surgeTestUUID, "tls": true, "encryption": "none"}
	if got, err := produceSurgeOne(plain); err != nil || strings.Contains(got, "encryption") {
		t.Fatalf("encryption=none 不该写: %q %v", got, err)
	}
	for _, bad := range []string{"a,b", "a\"b", "a'b", "a\nb"} {
		p := Proxy{"name": "v", "type": "vless", "server": "a.com", "port": 443, "uuid": surgeTestUUID, "tls": true, "encryption": bad}
		if got, err := produceSurgeOne(p); err == nil {
			t.Errorf("encryption %q 有会切错行的字符,应跳过: %s", bad, got)
		}
	}
}

// 上游 a032bc1e「enables Surge VLESS Vision with encryption on RAW, WebSocket and XHTTP」:
// 开了 Encryption,Vision 不再要求 TLS / RAW;gRPC 仍不能带 Vision。
func TestSurgeVLESSVisionWithEncryption(t *testing.T) {
	enc := "mlkem768x25519plus.native.1rtt." + strings.Repeat("A", 43)
	for _, network := range []string{"tcp", "ws", "xhttp"} {
		p := Proxy{"name": "Vision", "type": "vless", "server": "example.com", "port": 443, "uuid": surgeTestUUID,
			"flow": "xtls-rprx-vision", "encryption": enc, "network": network}
		got, err := produceSurgeOne(p)
		if err != nil {
			t.Fatalf("%s 不该跳过: %v", network, err)
		}
		if !strings.Contains(got, ",flow=xtls-rprx-vision,encryption="+enc) || strings.Contains(got, "tls=true") {
			t.Errorf("%s: %s", network, got)
		}
	}
	grpc := Proxy{"name": "Vision", "type": "vless", "server": "example.com", "port": 443, "uuid": surgeTestUUID,
		"flow": "xtls-rprx-vision", "encryption": enc, "network": "grpc", "tls": true}
	if got, err := produceSurgeOne(grpc); err == nil {
		t.Fatalf("gRPC + Vision 应跳过: %s", got)
	}
}

// supportsVlessTransportSecurity 的组合表(上游 b90aab77 Surfboard 用例 + Surge 用例)。
func TestSupportsVlessTransportSecurity(t *testing.T) {
	reality := map[string]interface{}{"public-key": strings.Repeat("A", 43)}
	enc := "mlkem768x25519plus.native.1rtt.x"
	for _, tc := range []struct {
		name string
		p    Proxy
		want bool
	}{
		{"grpc-reality", Proxy{"network": "grpc", "reality-opts": reality}, true},
		{"grpc-plain", Proxy{"network": "grpc"}, false},
		{"grpc-vision", Proxy{"network": "grpc", "flow": "xtls-rprx-vision", "reality-opts": reality}, false},
		{"ws-reality", Proxy{"network": "ws", "reality-opts": reality}, false},
		{"ws-tls-vision-none", Proxy{"network": "ws", "tls": true, "flow": "xtls-rprx-vision", "encryption": "none"}, false},
		{"ws-vision-enc", Proxy{"network": "ws", "flow": "xtls-rprx-vision", "encryption": enc}, true},
		{"xhttp-reality-vision", Proxy{"network": "xhttp", "flow": "xtls-rprx-vision", "reality-opts": reality}, false},
		{"tcp-vision-plain", Proxy{"network": "tcp", "flow": "xtls-rprx-vision"}, false},
		{"tcp-vision-tls", Proxy{"network": "tcp", "flow": "xtls-rprx-vision", "tls": true}, true},
		{"raw-vision-reality", Proxy{"network": "raw", "flow": "xtls-rprx-vision", "reality-opts": reality}, true},
		{"xhttp-plain", Proxy{"network": "xhttp"}, true},
	} {
		if got := supportsVlessTransportSecurity(tc.p); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}
