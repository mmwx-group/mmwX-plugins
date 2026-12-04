package substore

import (
	"strings"
	"testing"
)

// loonXhttpProxy 上游 XHTTP 用例里的 Split 节点:VLESS,上行 upload.example.com:443,xhttp-opts 由各用例补。
func loonXhttpProxy(extra Proxy, xhttp map[string]interface{}) Proxy {
	proxy := Proxy{"type": "vless", "name": "Split", "server": "upload.example.com", "port": 443, "uuid": loonTestUUID, "network": "xhttp"}
	for k, v := range extra {
		proxy[k] = v
	}
	opts := map[string]interface{}{"mode": "stream-up"}
	for k, v := range xhttp {
		opts[k] = v
	}
	proxy["xhttp-opts"] = opts
	return proxy
}

func loonMustProduce(t *testing.T, proxy Proxy) string {
	t.Helper()
	out, err := NewLoonProducer().ProduceOne(proxy, "", nil)
	if err != nil {
		t.Fatalf("%v: %v", proxy, err)
	}
	return out
}

func loonMustReject(t *testing.T, proxy Proxy, reason string) {
	t.Helper()
	out, err := NewLoonProducer().ProduceOne(proxy, "", nil)
	if err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("应报 %q, 得到 %q / %v\n节点 %v", reason, out, err, proxy)
	}
}

// 上游 Sub-Store 85948dcf / 838bf242「round-trips Loon XHTTP XMUX and independent download options」的输出部分。
func TestLoonXhttpDownloadUpstream85948dcf(t *testing.T) {
	proxy := Proxy{"type": "trojan", "name": "Split", "server": "upload.example.com", "port": 443, "password": "secret",
		"network": "xhttp", "tls": true, "alpn": []interface{}{"h3"},
		"xhttp-opts": map[string]interface{}{
			"mode": "stream-up",
			"reuse-settings": map[string]interface{}{
				"max-connections": "3", "h-max-request-times": "600-900", "h-keep-alive-period": 0,
			},
			"download-settings": map[string]interface{}{
				"server": "download.example.com", "port": 8443, "host": "cdn.example.com", "path": "/down?route=a,b",
				"alpn": []interface{}{"h3", "h2"}, "tls": true, "servername": "peer.example.com", "skip-cert-verify": false,
				"client-fingerprint": "chrome", "fingerprint": "cert-pin", "tls-pubkey-sha256": "key-pin",
				"reuse-settings": map[string]interface{}{
					"max-concurrency": "8-16", "c-max-reuse-times": "0", "h-max-reusable-secs": "1800-3000", "h-keep-alive-period": -1,
				},
				"x-padding-bytes": "100-300", "x-padding-obfs-mode": false, "session-placement": "header", "session-key": "X-Session",
				// 分享链接解析出来的请求头是 map[string]string
				"headers": map[string]string{"X-Trace": "a,b", "X-Origin": "https://example.org"},
			},
		},
	}
	want := `Split=trojan,upload.example.com,443,"secret",transport=xhttp,alpn="h3",xhttp-mode=stream-up,` +
		`xhttp-xmux-max-connections=3,xhttp-xmux-http-max-requests=600-900,xhttp-xmux-http-keepalive-secs=0,` +
		`xhttp-download-server=download.example.com,xhttp-download-port=8443,xhttp-download-host=cdn.example.com,xhttp-download-path="/down?route=a,b",` +
		`xhttp-download-alpn="h3,h2",xhttp-download-over-tls=true,xhttp-download-sni=peer.example.com,xhttp-download-skip-cert-verify=false,` +
		`xhttp-download-tls-profile=chrome,xhttp-download-tls-cert-sha256=cert-pin,xhttp-download-tls-pubkey-sha256=key-pin,` +
		`xhttp-download-xmux-max-concurrency=8-16,xhttp-download-xmux-max-reuse-times=0,xhttp-download-xmux-http-max-reusable-secs=1800-3000,xhttp-download-xmux-http-keepalive-secs=-1,` +
		`xhttp-download-padding-bytes=100-300,xhttp-download-padding-obfs-mode=false,xhttp-download-session-id-placement=header,xhttp-download-session-id-key=X-Session,` +
		`xhttp-download-header="X-Origin: https://example.org",xhttp-download-header="X-Trace: a,b"`
	if got := loonMustProduce(t, proxy); got != want {
		t.Fatalf("\n got  %s\n want %s", got, want)
	}

	// 下行 REALITY:public-key / short-id 照写(short-id 空串加引号)
	got := loonMustProduce(t, loonXhttpProxy(Proxy{"tls": true, "alpn": []interface{}{"h3"}}, map[string]interface{}{
		"download-settings": map[string]interface{}{"server": "download.example.com", "port": 8443, "servername": "peer.example.com", "tls": true,
			"reality-opts": map[string]interface{}{"public-key": "public-key", "short-id": ""}},
	}))
	for _, want := range []string{",xhttp-download-sni=peer.example.com", `,xhttp-download-public-key=public-key,xhttp-download-short-id=""`} {
		if !strings.Contains(got, want) {
			t.Fatalf("缺 %s:\n%s", want, got)
		}
	}
	// 主连接的请求头是 map[string]string(分享链接 extra 解析出来的)也要输出
	got = loonMustProduce(t, loonXhttpProxy(nil, map[string]interface{}{"headers": map[string]string{"Host": "h.example.com", "X-A": "1"}}))
	if !strings.Contains(got, ",host=h.example.com") || !strings.Contains(got, `,xhttp-header="X-A: 1"`) {
		t.Fatalf("请求头没输出:\n%s", got)
	}
}

// 上游 838bf242「allows both Loon XHTTP XMUX quotas only for an endpoint using HTTP/2」与
// 「checks inherited XMUX quotas against the independent HTTP/3 download」。
func TestLoonXhttpXmuxQuotasByHTTPVersion(t *testing.T) {
	reality := map[string]interface{}{"public-key": "key"}
	for _, download := range []bool{false, true} {
		xmux := "xhttp-xmux"
		if download {
			xmux = "xhttp-download-xmux"
		}
		for _, c := range []struct {
			security   map[string]interface{}
			alpn       []interface{}
			allowsBoth bool
		}{
			{nil, []interface{}{"h2"}, false},
			{map[string]interface{}{"tls": true}, nil, true},
			{map[string]interface{}{"tls": true}, []interface{}{"http/1.1"}, false},
			{map[string]interface{}{"tls": true}, []interface{}{"h2"}, true},
			{map[string]interface{}{"tls": true}, []interface{}{"h3"}, false},
			{map[string]interface{}{"tls": true}, []interface{}{"h3", "http/1.1"}, true},
			{map[string]interface{}{"tls": true}, []interface{}{"http/1.1", "h3"}, true},
			{map[string]interface{}{"tls": true, "reality-opts": reality}, []interface{}{"h3"}, true},
		} {
			build := func(concurrency string) Proxy {
				endpoint := map[string]interface{}{}
				for k, v := range c.security {
					endpoint[k] = v
				}
				if c.alpn != nil {
					endpoint["alpn"] = c.alpn
				}
				endpoint["reuse-settings"] = map[string]interface{}{"max-concurrency": concurrency, "max-connections": "3-4"}
				if download {
					endpoint["server"], endpoint["port"] = "download.example.com", 8443
					return loonXhttpProxy(nil, map[string]interface{}{"download-settings": endpoint})
				}
				reuse := endpoint["reuse-settings"]
				delete(endpoint, "reuse-settings")
				return loonXhttpProxy(Proxy(endpoint), map[string]interface{}{"reuse-settings": reuse})
			}
			if c.allowsBoth {
				got := loonMustProduce(t, build("0-8"))
				if !strings.Contains(got, ","+xmux+"-max-concurrency=0-8") || !strings.Contains(got, ","+xmux+"-max-connections=3-4") {
					t.Fatalf("%s %v %v:\n%s", xmux, c.security, c.alpn, got)
				}
				continue
			}
			loonMustReject(t, build("0-8"), xmux+"-max-concurrency and "+xmux+"-max-connections")
			// max-concurrency 为 0 不算正数,可以同时写
			if got := loonMustProduce(t, build("0")); !strings.Contains(got, ","+xmux+"-max-connections=3-4") {
				t.Fatalf("%s %v %v:\n%s", xmux, c.security, c.alpn, got)
			}
		}
	}

	// HTTP/3 的下行没写自己的 XMUX:按沿用的上行那组检查
	inherited := func(downloadReuse map[string]interface{}) Proxy {
		ds := map[string]interface{}{"server": "download.example.com", "port": 443, "tls": true, "alpn": []interface{}{"h3"}}
		if downloadReuse != nil {
			ds["reuse-settings"] = downloadReuse
		}
		return loonXhttpProxy(Proxy{"tls": true}, map[string]interface{}{
			"reuse-settings":    map[string]interface{}{"max-concurrency": "8", "max-connections": "3"},
			"download-settings": ds,
		})
	}
	loonMustReject(t, inherited(nil), "h3 (inherited from the upload)")
	if got := loonMustProduce(t, inherited(map[string]interface{}{"max-concurrency": "0"})); !strings.Contains(got, ",xhttp-download-xmux-max-concurrency=0") {
		t.Fatalf("下行写了自己的 XMUX 应放行:\n%s", got)
	}
}

// 上游 85948dcf「validates the range of every Loon XHTTP XMUX field on both endpoints」。
func TestLoonXhttpXmuxRanges(t *testing.T) {
	subKeys := map[string]string{
		"max-concurrency": "max-concurrency", "max-connections": "max-connections", "max-reuse-times": "c-max-reuse-times",
		"http-max-requests": "h-max-request-times", "http-max-reusable-secs": "h-max-reusable-secs", "http-keepalive-secs": "h-keep-alive-period",
	}
	for _, download := range []bool{false, true} {
		prefix := "xhttp-xmux"
		if download {
			prefix = "xhttp-download-xmux"
		}
		build := func(key string, value interface{}) Proxy {
			reuse := map[string]interface{}{subKeys[key]: value}
			if download {
				return loonXhttpProxy(Proxy{"tls": true, "alpn": []interface{}{"h2"}}, map[string]interface{}{
					"download-settings": map[string]interface{}{"server": "download.example.com", "port": 8443, "tls": true,
						"alpn": []interface{}{"h2"}, "reuse-settings": reuse},
				})
			}
			return loonXhttpProxy(Proxy{"tls": true, "alpn": []interface{}{"h2"}}, map[string]interface{}{"reuse-settings": reuse})
		}
		for _, c := range []struct {
			key            string
			invalid, valid interface{}
		}{
			{"max-concurrency", "8-2", "8-16"},
			{"max-connections", "-1", "3"},
			{"max-reuse-times", "invalid", "0"},
			{"http-max-requests", "1.5", "600-900"},
			{"http-max-reusable-secs", "-5", "1800"},
			{"http-keepalive-secs", -2, -1},
			{"http-keepalive-secs", "10-20", "0"},
			{"http-keepalive-secs", "1.5", 15},
			{"max-concurrency", 1.5, 16},
			{"max-connections", true, "+3"},
		} {
			option := prefix + "-" + c.key
			loonMustReject(t, build(c.key, c.invalid), option+" must be")
			if got := loonMustProduce(t, build(c.key, c.valid)); !strings.Contains(got, ","+option+"="+loonValueText(c.valid)) {
				t.Fatalf("%s=%v 应输出:\n%s", option, c.valid, got)
			}
		}
	}
}

// 上游 85948dcf「uses a non-blank server for Loon XHTTP downloads」与「validates Loon XHTTP download port boundaries on export」。
func TestLoonXhttpDownloadServerAndPort(t *testing.T) {
	for _, c := range []struct {
		server interface{}
		want   string
	}{
		{nil, "upload.example.com"},
		{"", "upload.example.com"},
		{"  ", "upload.example.com"},
		{" download.example.com ", "download.example.com"},
	} {
		ds := map[string]interface{}{"port": 8443}
		if c.server != nil {
			ds["server"] = c.server
		}
		if got := loonMustProduce(t, loonXhttpProxy(nil, map[string]interface{}{"download-settings": ds})); !strings.Contains(got, ",xhttp-download-server="+c.want+",") {
			t.Fatalf("%q:\n%s", c.server, got)
		}
	}
	loonMustReject(t, loonXhttpProxy(Proxy{"server": " "}, map[string]interface{}{"download-settings": map[string]interface{}{"server": " ", "port": 8443}}),
		"xhttp-download-server requires a server address")

	withPort := func(port interface{}) Proxy {
		ds := map[string]interface{}{"server": "download.example.com"}
		if port != nil {
			ds["port"] = port
		}
		return loonXhttpProxy(nil, map[string]interface{}{"download-settings": ds})
	}
	for _, port := range []interface{}{0, -1, 70000, 443.5, "invalid", "0x1bb"} {
		loonMustReject(t, withPort(port), "xhttp-download-port must be an integer")
	}
	for _, c := range []struct {
		port interface{}
		want string
	}{{1, "1"}, {65535, "65535"}, {"8443", "8443"}, {float64(8443), "8443"}, {nil, "443"}} {
		if got := loonMustProduce(t, withPort(c.port)); !strings.HasSuffix(got, ",xhttp-download-port="+c.want) {
			t.Fatalf("%v:\n%s", c.port, got)
		}
	}
}

// 上游 838bf242「preserves the configured Loon XHTTP main ALPN list」:alpn 只留 http/1.1 / h2 / h3、照原顺序写一次;
// 一个合法值都没有报错;上行只配 h3 必须有 TLS(Trojan 一律算 TLS)。
func TestLoonXhttpMainAlpn(t *testing.T) {
	reality := map[string]interface{}{"public-key": strings.Repeat("A", 43)}
	for _, c := range []struct {
		settings Proxy
		reason   string
	}{
		{Proxy{"tls": false, "alpn": []interface{}{"h3"}}, "h3 requires TLS"},
		{Proxy{"type": "vmess", "alpn": []interface{}{"h3"}}, "h3 requires TLS"},
		{Proxy{"tls": true, "alpn": []interface{}{"h4", "unknown"}}, "XHTTP alpn must include"},
	} {
		loonMustReject(t, loonXhttpProxy(c.settings, nil), c.reason)
	}
	if got := loonMustProduce(t, loonXhttpProxy(Proxy{"tls": false}, nil)); strings.Contains(got, ",alpn=") {
		t.Fatalf("没配 alpn 不该输出:\n%s", got)
	}
	for _, c := range []struct {
		settings Proxy
		alpn     string
	}{
		{Proxy{"tls": false, "alpn": []interface{}{"h2"}}, "h2"},
		{Proxy{"tls": false, "alpn": []interface{}{"h3", "http/1.1"}}, "h3,http/1.1"},
		{Proxy{"tls": true, "alpn": []interface{}{"http/1.1", "h2", "h3"}}, "http/1.1,h2,h3"},
		{Proxy{"tls": true, "alpn": "http/1.1, h2, unknown"}, "http/1.1,h2"},
		{Proxy{"reality-opts": reality, "tls": true, "alpn": []interface{}{"h3", "h2"}}, "h3,h2"},
		{Proxy{"type": "trojan", "password": "secret", "reality-opts": reality, "alpn": []interface{}{"h3"}}, "h3"},
		{Proxy{"type": "trojan", "password": "secret", "alpn": []string{"h2", "h3"}}, "h2,h3"},
		{Proxy{"type": "vmess", "tls": true, "alpn": []interface{}{"h3"}}, "h3"},
	} {
		got := loonMustProduce(t, loonXhttpProxy(c.settings, nil))
		if !strings.Contains(got, `,alpn="`+c.alpn+`"`) || strings.Count(got, ",alpn=") != 1 {
			t.Fatalf("%v: 应只写一次 alpn=%q:\n%s", c.settings, c.alpn, got)
		}
	}
}

// 上游 85948dcf「rejects incomplete REALITY for Loon XHTTP downloads」与 838bf242「enforces Loon XHTTP download ALPN
// and certificate settings by security」。
func TestLoonXhttpDownloadSecurity(t *testing.T) {
	key := strings.Repeat("A", 43)
	reality := map[string]interface{}{"public-key": key}
	makeProxy := func(settings map[string]interface{}) Proxy {
		ds := map[string]interface{}{"server": "download.example.com", "port": 8443}
		for k, v := range settings {
			ds[k] = v
		}
		return loonXhttpProxy(Proxy{"tls": true}, map[string]interface{}{"download-settings": ds})
	}

	for _, proxy := range []Proxy{
		loonXhttpProxy(Proxy{"tls": true, "reality-opts": reality}, map[string]interface{}{
			"download-settings": map[string]interface{}{"server": "d", "port": 8443, "reality-opts": map[string]interface{}{"public-key": ""}}}),
		{"type": "vmess", "name": "Split", "server": "example.com", "port": 443, "uuid": loonTestUUID, "cipher": "aes-128-gcm", "alterId": 0, "network": "xhttp",
			"xhttp-opts": map[string]interface{}{"download-settings": map[string]interface{}{"server": "d", "port": 8443, "reality-opts": map[string]interface{}{"public-key": " "}}}},
		{"type": "trojan", "name": "Split", "server": "example.com", "port": 443, "password": "secret", "network": "xhttp",
			"xhttp-opts": map[string]interface{}{"download-settings": map[string]interface{}{"server": "d", "port": 8443, "reality-opts": map[string]interface{}{"short-id": "08"}}}},
	} {
		loonMustReject(t, proxy, "Loon XHTTP download REALITY requires a non-blank public-key")
	}

	with := func(base map[string]interface{}, extra map[string]interface{}) map[string]interface{} {
		out := map[string]interface{}{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	realityConflict := "conflicts with xhttp-download-over-tls=false"
	certificateConflict := "or TLS certificate fingerprints"
	for _, c := range []struct {
		settings map[string]interface{}
		reason   string
	}{
		{with(map[string]interface{}{"reality-opts": reality}, map[string]interface{}{"tls": false}), realityConflict},
		{with(map[string]interface{}{"reality-opts": reality}, map[string]interface{}{"tls": "false"}), realityConflict},
		{map[string]interface{}{"tls": true, "alpn": []interface{}{"unknown"}}, "xhttp-download-alpn must include"},
		{map[string]interface{}{"tls": true, "alpn": []interface{}{"h4", "unknown"}}, "xhttp-download-alpn must include"},
		{with(map[string]interface{}{"reality-opts": reality}, map[string]interface{}{"skip-cert-verify": true}), certificateConflict},
		{with(map[string]interface{}{"reality-opts": reality}, map[string]interface{}{"skip-cert-verify": "true"}), certificateConflict},
		{with(map[string]interface{}{"reality-opts": reality}, map[string]interface{}{"fingerprint": "cert-pin"}), certificateConflict},
		{with(map[string]interface{}{"reality-opts": reality}, map[string]interface{}{"tls-fingerprint": "cert-pin"}), certificateConflict},
		{with(map[string]interface{}{"reality-opts": reality}, map[string]interface{}{"tls-pubkey-sha256": "key-pin"}), certificateConflict},
	} {
		loonMustReject(t, makeProxy(c.settings), c.reason)
	}

	for _, c := range []struct {
		settings map[string]interface{}
		alpn     string
	}{
		{map[string]interface{}{"alpn": []interface{}{"http/1.1"}}, "http/1.1"},
		{map[string]interface{}{"tls": false, "alpn": []interface{}{"h3"}}, "h3"},
		{map[string]interface{}{"alpn": []interface{}{"h2", "http/1.1"}}, "h2,http/1.1"},
		{map[string]interface{}{"alpn": []interface{}{"h2, http/1.1"}}, "h2,http/1.1"},
		{map[string]interface{}{"alpn": "h2, http/1.1"}, "h2,http/1.1"},
		{map[string]interface{}{"tls": true, "alpn": []interface{}{"http/1.1"}}, "http/1.1"},
		{map[string]interface{}{"tls": true, "alpn": []interface{}{"http/1.1", "h2"}}, "http/1.1,h2"},
		{map[string]interface{}{"tls": "true", "alpn": []interface{}{"http/1.1", "h2", "h3"}}, "http/1.1,h2,h3"},
		{with(map[string]interface{}{"reality-opts": reality}, map[string]interface{}{"alpn": []interface{}{"h3", "h2"}}), "h3,h2"},
	} {
		if got := loonMustProduce(t, makeProxy(c.settings)); !strings.Contains(got, `,xhttp-download-alpn="`+c.alpn+`"`) {
			t.Fatalf("%v: 缺 xhttp-download-alpn=%q:\n%s", c.settings, c.alpn, got)
		}
	}
	for _, settings := range []map[string]interface{}{{}, {"tls": true}, {"reality-opts": reality}} {
		if got := loonMustProduce(t, makeProxy(settings)); strings.Contains(got, ",alpn=") || strings.Contains(got, ",xhttp-download-alpn=") {
			t.Fatalf("%v: 没配 alpn 不该输出:\n%s", settings, got)
		}
	}

	// REALITY 下行:skip-cert-verify=false、空的证书指纹都不输出
	got := loonMustProduce(t, makeProxy(with(map[string]interface{}{"reality-opts": reality},
		map[string]interface{}{"skip-cert-verify": false, "fingerprint": "", "tls-pubkey-sha256": ""})))
	if !strings.Contains(got, ",xhttp-download-public-key=") {
		t.Fatalf("缺 xhttp-download-public-key:\n%s", got)
	}
	for _, field := range []string{"skip-cert-verify", "tls-cert-sha256", "tls-pubkey-sha256"} {
		if strings.Contains(got, "xhttp-download-"+field+"=") {
			t.Fatalf("REALITY 下行不该写 %s:\n%s", field, got)
		}
	}
}
