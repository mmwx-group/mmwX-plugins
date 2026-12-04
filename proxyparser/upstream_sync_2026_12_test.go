package proxyparser

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

// 2026-12 跟上游 Sub-Store 同步的 URI 解析 / URI 输出(用例大多译自上游
// backend/src/test/proxy-parsers 与 proxy-producers)。

const syncUUID = "9a6d0d6e-3f1c-4a4b-9a52-1d2b3c4d5e6f"

func mustParse(t *testing.T, uri string) map[string]any {
	t.Helper()
	node, err := Parse(uri)
	if err != nil {
		t.Fatalf("%s 解析失败: %v", uri, err)
	}
	return node
}

// asJSON 节点按 JSON 往返一次(模拟存成 YAML 再读回,map[string]string 变成 map[string]any)。
func asJSON(t *testing.T, node map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(node)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func produceURI(t *testing.T, node map[string]any) string {
	t.Helper()
	uri, err := substore.NewURIProducer().ProduceOne(substore.Proxy(asJSON(t, node)))
	if err != nil {
		t.Fatal(err)
	}
	if uri == "" {
		t.Fatalf("没有输出: %v", node)
	}
	return uri
}

func wsOptsOf(t *testing.T, node map[string]any) map[string]any {
	t.Helper()
	if node["network"] != "ws" {
		t.Fatalf("network 应为 ws: %v", node)
	}
	opts, ok := node["ws-opts"].(map[string]any)
	if !ok {
		t.Fatalf("没有 ws-opts: %v", node)
	}
	return opts
}

func wsHost(opts map[string]any) string {
	switch h := opts["headers"].(type) {
	case map[string]string:
		return h["Host"]
	case map[string]any:
		s, _ := h["Host"].(string)
		return s
	}
	return ""
}

// ① HTTPUpgrade 解析成 ws + v2ray-http-upgrade(mihomo 没有 httpupgrade 这种 network)
func TestParseHTTPUpgradeAsWebSocket(t *testing.T) {
	type want struct {
		path, host, ed, eh string
	}
	vmessJSON := func(extra map[string]any) string {
		m := map[string]any{"ps": "VMess Upgrade", "add": "vmess-upgrade.example.com", "port": "443", "id": syncUUID,
			"aid": "0", "scy": "auto", "net": "httpupgrade", "host": "upgrade.example.com", "path": "/upgrade"}
		for k, v := range extra {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	}
	ssUser := url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:secret")))
	cases := []struct {
		uri  string
		want want
	}{
		// VLESS(上游 v2ray-and-platforms.spec.js)
		{"vless://" + syncUUID + "@vless-upgrade.example.com:443?type=httpupgrade&host=upgrade.example.com&path=%2Fupgrade#VLESS%20Upgrade",
			want{path: "/upgrade", host: "upgrade.example.com"}},
		{"vless://" + syncUUID + "@vless-upgrade.example.com:443?type=httpupgrade&host=upgrade.example.com&path=%2Fupgrade&ed=1024&eh=X-Upgrade#VLESS%20Upgrade%20Early",
			want{path: "/upgrade", host: "upgrade.example.com", ed: "1024", eh: "X-Upgrade"}},
		{"vless://" + syncUUID + "@vless-upgrade.example.com:443?type=httpupgrade&host=upgrade.example.com&path=%2Fupgrade%3Fa%3D1%26ed%3D1024%26b%3D2#x",
			want{path: "/upgrade?a=1&b=2", host: "upgrade.example.com", ed: "1024"}},
		// path 里的 ed 优先于单独的 ed
		{"vless://" + syncUUID + "@vless-upgrade.example.com:443?type=httpupgrade&host=upgrade.example.com&path=%2Fupgrade%3Fed%3D1024&ed=2048#x",
			want{path: "/upgrade", host: "upgrade.example.com", ed: "1024"}},
		// VLESS 风格的 vmess:// 同一套
		{"vmess://" + syncUUID + "@v.example.com:443?type=httpupgrade&host=upgrade.example.com&path=%2Fupgrade&security=tls",
			want{path: "/upgrade", host: "upgrade.example.com"}},
		// V2RayN JSON
		{vmessJSON(nil), want{path: "/upgrade", host: "upgrade.example.com"}},
		{vmessJSON(map[string]any{"path": "/upgrade?a=1&ed=1024&b=2"}), want{path: "/upgrade?a=1&b=2", host: "upgrade.example.com", ed: "1024"}},
		{vmessJSON(map[string]any{"ed": "1024"}), want{path: "/upgrade", host: "upgrade.example.com", ed: "1024"}},
		// Trojan
		{"trojan://pass@t.example.com:443?type=httpupgrade&host=upgrade.example.com&path=%2Fup%3Fed%3D2048&sni=s.example.com#T",
			want{path: "/up", host: "upgrade.example.com", ed: "2048"}},
		// SS:path 只解一次码,%26ed%3D2048 不是 ed 参数(上游 uri.spec.js)
		{"ss://" + ssUser + "@ss-upgrade.example.com:443?type=httpupgrade&path=" + url.QueryEscape("/upgrade?redirect=%26ed%3D2048") + "&host=cdn.example.com&security=tls#SS",
			want{path: "/upgrade?redirect=%26ed%3D2048", host: "cdn.example.com"}},
	}
	for _, c := range cases {
		node := mustParse(t, c.uri)
		opts := wsOptsOf(t, node)
		if opts["v2ray-http-upgrade"] != true || opts["path"] != c.want.path || wsHost(opts) != c.want.host {
			t.Errorf("%s\n ws-opts 不对: %v", c.uri, opts)
		}
		if c.want.ed != "" {
			if opts["v2ray-http-upgrade-fast-open"] != true || opts["_v2ray-http-upgrade-ed"] != c.want.ed {
				t.Errorf("%s\n 早数据应为 %s: %v", c.uri, c.want.ed, opts)
			}
		} else if _, has := opts["v2ray-http-upgrade-fast-open"]; has {
			t.Errorf("%s\n 不该开早数据: %v", c.uri, opts)
		}
		if _, has := opts["max-early-data"]; has {
			t.Errorf("%s\n HTTPUpgrade 不写 max-early-data: %v", c.uri, opts)
		}
		if got, _ := opts["early-data-header-name"].(string); got != c.want.eh {
			t.Errorf("%s\n early-data-header-name = %q,应为 %q", c.uri, got, c.want.eh)
		}
	}

	// 普通 ws 照旧
	ws := wsOptsOf(t, mustParse(t, "vless://"+syncUUID+"@a.example.com:443?type=ws&path=%2Fws&host=h.example.com&ed=2048"))
	if _, has := ws["v2ray-http-upgrade"]; has || ws["max-early-data"] != 2048 {
		t.Errorf("普通 ws 不该变: %v", ws)
	}
}

// HTTPUpgrade 的早数据在 URI 往返后还在(写回 path 的 ?ed=)
func TestHTTPUpgradeURIRoundTrip(t *testing.T) {
	vmess, _ := json.Marshal(map[string]any{"ps": "VM", "add": "v.example.com", "port": "443", "id": syncUUID, "aid": "0",
		"net": "httpupgrade", "host": "upgrade.example.com", "path": "/upgrade?ed=1024", "tls": "tls"})
	ssUser := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:secret"))
	for _, uri := range []string{
		"vless://" + syncUUID + "@v.example.com:443?type=httpupgrade&security=tls&host=upgrade.example.com&path=%2Fupgrade&ed=1024&eh=X-Upgrade#a",
		"vmess://" + base64.StdEncoding.EncodeToString(vmess),
		"trojan://pass@t.example.com:443?type=httpupgrade&host=upgrade.example.com&path=%2Fupgrade%3Fed%3D1024#t",
		"ss://" + ssUser + "@s.example.com:443?type=httpupgrade&host=upgrade.example.com&path=%2Fupgrade%3Fed%3D1024&security=tls#s",
	} {
		first := wsOptsOf(t, mustParse(t, uri))
		out := produceURI(t, mustParse(t, uri))
		again := wsOptsOf(t, mustParse(t, out))
		for _, key := range []string{"path", "v2ray-http-upgrade", "v2ray-http-upgrade-fast-open", "_v2ray-http-upgrade-ed", "early-data-header-name"} {
			if !reflect.DeepEqual(first[key], again[key]) {
				t.Errorf("%s\n → %s\n %s: %v → %v", uri, out, key, first[key], again[key])
			}
		}
		if wsHost(again) != "upgrade.example.com" {
			t.Errorf("%s → %s: host 丢了 %v", uri, out, again)
		}
	}
}

// ② VLESS 的 type=splithttp 是 XHTTP 的旧名(上游 a032bc1e)
func TestParseVlessSplitHTTPAsXHTTP(t *testing.T) {
	node := mustParse(t, "vless://"+syncUUID+"@x.example.com:443?type=splithttp&security=tls&path=%2Fsp&host=cdn.example.com&mode=packet-up#sp")
	opts, _ := node["xhttp-opts"].(map[string]any)
	if node["network"] != "xhttp" || opts == nil || opts["path"] != "/sp" || opts["host"] != "cdn.example.com" || opts["mode"] != "packet-up" {
		t.Fatalf("splithttp 应解析成 xhttp: %v", node)
	}
}

// ③ 客户端指纹:VLESS 在 TLS 下也读;client-fingerprint / fingerprint 别名;trojan、https 也认(上游 eb8c97a2 / 1028246d)
func TestParseClientFingerprintAliases(t *testing.T) {
	vmessJSON, _ := json.Marshal(map[string]any{"add": "v.example.com", "port": 443, "id": syncUUID, "tls": "tls", "client-fingerprint": "qq"})
	cases := map[string]string{
		"vless://" + syncUUID + "@a.example.com:443?security=tls&fp=firefox":                "firefox",
		"vless://" + syncUUID + "@a.example.com:443?security=tls&client-fingerprint=safari": "safari",
		"vless://" + syncUUID + "@a.example.com:443?security=tls&fingerprint=ios":           "ios",
		"vless://" + syncUUID + "@a.example.com:443?security=reality&pbk=PK&fp=chrome":      "chrome",
		"vmess://" + syncUUID + "@example.com:443?security=tls&fp=ios":                      "ios",
		"vmess://" + base64.StdEncoding.EncodeToString(vmessJSON):                           "qq",
		"trojan://pass@a.example.com:443?fp=edge":                                           "edge",
		"trojan://pass@a.example.com:443?client-fingerprint=edge":                           "edge",
		"https://example.com:443?fp=android":                                                "android",
		"https://user:pass@example.com:8443?client-fingerprint=safari#h":                    "safari",
		"http://example.com:80?fp=android":                                                  "",
		"vless://" + syncUUID + "@a.example.com:443?security=tls":                           "",
	}
	for uri, want := range cases {
		got, _ := mustParse(t, uri)["client-fingerprint"].(string)
		if got != want {
			t.Errorf("%s: client-fingerprint = %q,应为 %q", uri, got, want)
		}
	}
}

// ④ V2RayN VMess 的 h2 多个 host 逗号分隔:解析成列表,URI 输出再逗号连回去(上游 9404971f)
func TestVmessH2MultipleHosts(t *testing.T) {
	share, _ := json.Marshal(map[string]any{"ps": "VMess H2", "add": "vmess.example.com", "port": "443", "id": syncUUID,
		"aid": "0", "net": "h2", "host": "a.example.com, b.example.com", "path": "/h2", "tls": "tls"})
	uri := "vmess://" + base64.StdEncoding.EncodeToString(share)
	node := mustParse(t, uri)
	h2, _ := node["h2-opts"].(map[string]any)
	if !reflect.DeepEqual(h2["host"], []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("h2 host 应拆成列表: %v", h2)
	}

	out := produceURI(t, node)
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(out, "vmess://"))
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg["host"] != "a.example.com,b.example.com" {
		t.Fatalf("URI 应写全两个 host: %s (%v)", raw, err)
	}
	again, _ := mustParse(t, out)["h2-opts"].(map[string]any)
	if !reflect.DeepEqual(again["host"], []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("往返后 host 不对: %v", again)
	}
}

// ⑤ anytls 密码编码 @ : / # ? 等(上游 f9cfc754);'+' '=' 与 trojan 一样保持字面量
func TestAnyTLSPasswordEncodingRoundTrip(t *testing.T) {
	for password, prefix := range map[string]string{
		"p@ss:w/rd#1?": "anytls://p%40ss%3Aw%2Frd%231%3F@anytls.example.com:443",
		"ab+cd=ef$&":   "anytls://ab+cd=ef$&@anytls.example.com:443",
		"中 文%":         "anytls://%E4%B8%AD%20%E6%96%87%25@anytls.example.com:443",
	} {
		out := produceURI(t, map[string]any{"type": "anytls", "name": "AnyTLS", "server": "anytls.example.com", "port": 443,
			"password": password, "sni": "anytls.example.com"})
		if !strings.HasPrefix(out, prefix) {
			t.Errorf("%q → %s,应以 %s 开头", password, out, prefix)
		}
		node := mustParse(t, out)
		if node["password"] != password || node["server"] != "anytls.example.com" {
			t.Errorf("%s 解析回来不对: %v", out, node)
		}
	}
}

// ⑥ mierus:// 多组 port / protocol 拆成多个节点,任一组不合法整条作废(上游 a86bbca9 / b711e331)
func TestParseMieruMultipleBindings(t *testing.T) {
	proxies, err := ParseSubscription(strings.Join([]string{
		"mierus://user%3Aname:p%40ss@[2001:db8::1]?port=443&port=8000-8002&protocol=TCP&protocol=UDP&profile=Default&multiplexing=MULTIPLEXING_HIGH&handshake-mode=HANDSHAKE_NO_WAIT&traffic-pattern=CI%2B%2FAQ%3D%3D#Mieru%20Node",
		"mierus://user:pass@example.com?port=8443&port=8444&protocol=TCP&protocol=TCP&profile=Other+Node",
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range proxies {
		names = append(names, p["name"].(string))
	}
	if want := []string{"Mieru Node:443/TCP", "Mieru Node:8000-8002/UDP", "Other Node:8443/TCP", "Other Node:8444/TCP"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("名字 = %v,应为 %v", names, want)
	}
	first, second := proxies[0], proxies[1]
	for k, v := range map[string]any{
		"type": "mieru", "server": "2001:db8::1", "username": "user:name", "password": "p@ss", "port": 443, "transport": "TCP",
		"udp": true, "multiplexing": "MULTIPLEXING_HIGH", "handshake-mode": "HANDSHAKE_NO_WAIT", "traffic-pattern": "CI+/AQ==",
	} {
		if !reflect.DeepEqual(first[k], v) {
			t.Errorf("第一组 %s = %v,应为 %v", k, first[k], v)
		}
	}
	if _, has := first["port-range"]; has {
		t.Errorf("单端口不该有 port-range: %v", first)
	}
	// 与上游不同:端口范围另外写 port(取起点),与单组链接一致
	if second["port-range"] != "8000-8002" || second["port"] != 8000 || second["transport"] != "UDP" {
		t.Errorf("第二组不对: %v", second)
	}

	// Parse 只能返回一个节点:取第一组(以前被最后一组覆盖)
	if node := mustParse(t, "mierus://u:p@example.com?port=8443&port=8444&protocol=TCP&protocol=UDP&profile=P"); node["port"] != 8443 || node["transport"] != "TCP" || node["name"] != "P:8443/TCP" {
		t.Errorf("Parse 应取第一组: %v", node)
	}

	before := "mierus://user:pass@example.com?port=1&protocol=TCP&profile=First"
	after := "mierus://user:pass@example.com?port=65535-65535&protocol=UDP&profile=Last"
	for _, c := range [][2]string{{"443-", "TCP"}, {"0", "TCP"}, {"65536", "UDP"}, {"0-443", "TCP"}, {"443-65536", "UDP"}, {"444-443", "TCP"}, {"443", "QUIC"}} {
		invalid := "mierus://user:pass@example.com?port=443&port=" + c[0] + "&protocol=TCP&protocol=" + c[1]
		got, _ := ParseSubscription(strings.Join([]string{before, invalid, after}, "\n"))
		var names []string
		for _, p := range got {
			names = append(names, p["name"].(string))
		}
		if !reflect.DeepEqual(names, []string{"First", "Last"}) {
			t.Errorf("%s/%s: %v,整条应作废", c[0], c[1], names)
		}
	}
	// port 与 protocol 个数对不上也作废
	if _, err := Parse("mierus://u:p@example.com?port=443&port=444&protocol=TCP"); err == nil {
		t.Error("个数不一致应报错")
	}
}

// transport / protocol 转大写,都写了以 protocol 为准(上游 b711e331)
func TestParseMieruTransportNormalization(t *testing.T) {
	first := mustParse(t, "mierus://user:pass@example.com?udp=1&transport=tcp&port=44147&profile=🇰🇷kr_mieru&user-hint-is-mandatory=1")
	if first["name"] != "🇰🇷kr_mieru" || first["port"] != 44147 || first["transport"] != "TCP" {
		t.Errorf("第一条不对: %v", first)
	}
	if second := mustParse(t, "mierus://user:pass@example.com?port=443&transport=tcp&protocol=udp&profile=Explicit"); second["transport"] != "UDP" {
		t.Errorf("protocol 优先: %v", second)
	}
	if n := mustParse(t, "mieru://a:b@example.com:2999?transport=udp#n"); n["transport"] != "UDP" || n["port"] != 2999 {
		t.Errorf("社区写法也转大写: %v", n)
	}
}

// Mieru 经 URI 输出再导回来
func TestMieruURIRoundTrip(t *testing.T) {
	src := map[string]any{"type": "mieru", "name": "Mieru #1", "server": "2001:db8::1", "username": "user:name",
		"password": "p@ss:w/rd#1?", "port": 8000, "port-range": "8000-8002", "transport": "UDP",
		"multiplexing": "MULTIPLEXING_HIGH", "handshake-mode": "HANDSHAKE_NO_WAIT", "traffic-pattern": "CI+/AQ=="}
	out := produceURI(t, src)
	node := mustParse(t, out)
	for k, v := range src {
		if !reflect.DeepEqual(node[k], v) {
			t.Errorf("%s\n %s = %v,应为 %v", out, k, node[k], v)
		}
	}
}

// ⑦ Shadowrocket 非标 VLESS(上游 1028246d)
func TestParseShadowrocketVless(t *testing.T) {
	base := base64.StdEncoding.EncodeToString([]byte("none:" + syncUUID + "@shadowrocket-vless.example.com:443"))
	node := mustParse(t, "vless://"+base+"?remarks=Shadowrocket%20VLESS&tls=1&obfs=websocket&obfsParam=ws.shadow.example.com&path=%2Fshadow&xtls=2")
	for k, v := range map[string]any{
		"type": "vless", "name": "Shadowrocket VLESS", "server": "shadowrocket-vless.example.com", "port": 443,
		"uuid": syncUUID, "tls": true, "flow": "xtls-rprx-vision",
	} {
		if !reflect.DeepEqual(node[k], v) {
			t.Errorf("base64 地址 %s = %v,应为 %v", k, node[k], v)
		}
	}
	if opts := wsOptsOf(t, node); opts["path"] != "/shadow" || wsHost(opts) != "ws.shadow.example.com" {
		t.Errorf("ws-opts 不对: %v", opts)
	}
	if _, has := node["reality-opts"]; has {
		t.Errorf("没有公钥不该是 REALITY: %v", node)
	}

	plain := mustParse(t, "vless://"+syncUUID+"@shadowrocket-vless.example.com:443?obfs=websocket&obfsParam=ws.shadow.example.com&path=/shadow&remarks=Shadowrocket%20VLESS&tls=1&peer=sni.shadow.example.com&udp=1&fingerprint=safari")
	for k, v := range map[string]any{
		"name": "Shadowrocket VLESS", "uuid": syncUUID, "tls": true, "servername": "sni.shadow.example.com",
		"udp": true, "client-fingerprint": "safari",
	} {
		if !reflect.DeepEqual(plain[k], v) {
			t.Errorf("普通地址 %s = %v,应为 %v", k, plain[k], v)
		}
	}
	if opts := wsOptsOf(t, plain); opts["path"] != "/shadow" || wsHost(opts) != "ws.shadow.example.com" {
		t.Errorf("ws-opts 不对: %v", opts)
	}

	// obfsParam 写成 JSON 请求头
	jsonHeaders := mustParse(t, "vless://"+syncUUID+"@a.example.com:443?type=ws&obfsParam="+url.QueryEscape(`{"Host":"h.example.com","User-Agent":"UA"}`))
	if h, _ := wsOptsOf(t, jsonHeaders)["headers"].(map[string]string); h["Host"] != "h.example.com" || h["User-Agent"] != "UA" {
		t.Errorf("JSON 请求头不对: %v", h)
	}
	// 带公钥就是 REALITY
	reality := mustParse(t, "vless://"+base+"?tls=1&pbk=PUBKEY&sid=ab&fp=chrome")
	if ro, _ := reality["reality-opts"].(map[string]any); ro["public-key"] != "PUBKEY" || reality["tls"] != true {
		t.Errorf("应为 REALITY: %v", reality)
	}
	// 写了 security 时 tls=1 不算数;xtls=1 → direct
	none := mustParse(t, "vless://"+syncUUID+"@a.example.com:443?security=none&tls=1&xtls=1")
	if none["tls"] != false || none["flow"] != "xtls-rprx-direct" {
		t.Errorf("security=none 时 tls 应为 false、xtls=1 是 direct: %v", none)
	}
	if n := mustParse(t, "vless://"+syncUUID+"@a.example.com:443?security=tls&flow=xtls-rprx-vision&xtls=1#n"); n["flow"] != "xtls-rprx-vision" || n["name"] != "n" {
		t.Errorf("flow 优先于 xtls: %v", n)
	}
}

// ⑧ XHTTP extra 的 maxReceiveBufferPerStream ↔ xhttp-opts.max-receive-buffer-per-stream(上游 731d424c)
func TestParseXHTTPReceiveWindow(t *testing.T) {
	parseExtra := func(extra any) map[string]any {
		b, _ := json.Marshal(extra)
		node := mustParse(t, "vless://"+syncUUID+"@xhttp.example.com:443?type=xhttp&mode=stream-up&extra="+url.QueryEscape(string(b)))
		opts, _ := node["xhttp-opts"].(map[string]any)
		return opts
	}
	for _, v := range []any{8388608, "8388608", 0, 2147483647} {
		opts := parseExtra(map[string]any{"maxReceiveBufferPerStream": v})
		want := map[any]int{8388608: 8388608, "8388608": 8388608, 0: 0, 2147483647: 2147483647}[v]
		if opts["max-receive-buffer-per-stream"] != want {
			t.Errorf("%v → %v", v, opts["max-receive-buffer-per-stream"])
		}
	}
	// 不合法的值不写;下行 extra 里的优先于 xhttpSettings 里的(上游用例)
	for _, v := range []any{-1, 1.5, 2147483648, "1-1024", false} {
		opts := parseExtra(map[string]any{
			"maxReceiveBufferPerStream": v,
			"downloadSettings": map[string]any{"network": "xhttp", "xhttpSettings": map[string]any{
				"maxReceiveBufferPerStream": "8388608", "extra": map[string]any{"maxReceiveBufferPerStream": "0"}}},
		})
		if _, has := opts["max-receive-buffer-per-stream"]; has {
			t.Errorf("%v 不合法,不该写: %v", v, opts)
		}
		if ds, _ := opts["download-settings"].(map[string]any); ds["max-receive-buffer-per-stream"] != 0 {
			t.Errorf("下行应为 0: %v", ds)
		}
	}
}

// 接收缓冲经 URI 往返:主连接照写,下行只在 download-settings 写了才写(不沿用主连接)
func TestXHTTPReceiveWindowURIRoundTrip(t *testing.T) {
	for _, dlWindow := range []any{0, 2147483647, nil} {
		ds := map[string]any{"server": "download.example.com"}
		if dlWindow != nil {
			ds["max-receive-buffer-per-stream"] = dlWindow
		}
		out := produceURI(t, map[string]any{"type": "vless", "name": "XHTTP Receive Window", "server": "xhttp.example.com",
			"port": 443, "uuid": syncUUID, "tls": true, "network": "xhttp",
			"xhttp-opts": map[string]any{"mode": "stream-up", "max-receive-buffer-per-stream": 8388608, "download-settings": ds}})
		u, _ := url.Parse(out)
		var extra map[string]any
		if err := json.Unmarshal([]byte(u.Query().Get("extra")), &extra); err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		if extra["maxReceiveBufferPerStream"] != float64(8388608) {
			t.Errorf("主连接: %v", extra)
		}
		xs := extra["downloadSettings"].(map[string]any)["xhttpSettings"].(map[string]any)
		if dlWindow == nil {
			if _, has := xs["maxReceiveBufferPerStream"]; has {
				t.Errorf("下行没写不该沿用主连接: %v", xs)
			}
		} else if xs["maxReceiveBufferPerStream"] != float64(dlWindow.(int)) {
			t.Errorf("下行: %v", xs)
		}

		opts, _ := mustParse(t, out)["xhttp-opts"].(map[string]any)
		if opts["max-receive-buffer-per-stream"] != 8388608 {
			t.Errorf("解析回来主连接: %v", opts)
		}
		got, has := opts["download-settings"].(map[string]any)["max-receive-buffer-per-stream"]
		if dlWindow == nil && has || dlWindow != nil && got != dlWindow {
			t.Errorf("解析回来下行 = %v,应为 %v", got, dlWindow)
		}
	}
}

// ⑨ SS 链接的传输层 / TLS / REALITY / extra(上游 d8fc0e69 与 URI_SS)
func TestParseShadowsocksTransportAndExtra(t *testing.T) {
	userInfo := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:example-password"))
	extra := `{"xmux":{"maxConcurrency":8,"cMaxReuseTimes":32},"headers":{"X-Test":"a+b=c&d#e"}}`
	uri := "ss://" + userInfo + "@ss.example.com:443?type=xhttp&security=tls&path=%2Fxhttp&extra=" + url.QueryEscape(extra) + "#SS%20XHTTP"
	node := mustParse(t, uri)
	if node["_extra"] != extra || node["network"] != "xhttp" || node["tls"] != true || node["cipher"] != "aes-128-gcm" {
		t.Fatalf("SS XHTTP 不对: %v", node)
	}
	out := produceURI(t, node)
	u, _ := url.Parse(out)
	if u.Query().Get("extra") != extra || u.Query().Get("type") != "xhttp" {
		t.Fatalf("URI 输出应带 extra: %s", out)
	}
	if again := mustParse(t, out); again["_extra"] != extra {
		t.Fatalf("往返丢了 extra: %v", again)
	}

	reality := mustParse(t, "ss://"+userInfo+"@ss.example.com:443?security=reality&pbk=PK&sid=ab&sni=www.example.com&fp=chrome&extra=%7B%7D#r")
	if ro, _ := reality["reality-opts"].(map[string]any); ro["public-key"] != "PK" || ro["short-id"] != "ab" || reality["_extra"] != "{}" ||
		reality["sni"] != "www.example.com" || reality["client-fingerprint"] != "chrome" {
		t.Errorf("SS REALITY 不对: %v", reality)
	}
	ws := mustParse(t, "ss://"+userInfo+"@ss.example.com:443?type=ws&path=%2Fws&host=cdn.example.com&extra=%7B%7D&alpn=h2,http/1.1#w")
	if opts := wsOptsOf(t, ws); opts["path"] != "/ws" || wsHost(opts) != "cdn.example.com" {
		t.Errorf("SS ws 不对: %v", ws)
	}
	if _, has := ws["_extra"]; has {
		t.Errorf("ws 不读 extra: %v", ws)
	}
	if !reflect.DeepEqual(ws["alpn"], []string{"h2", "http/1.1"}) {
		t.Errorf("alpn: %v", ws["alpn"])
	}
	grpc := mustParse(t, "ss://"+userInfo+"@ss.example.com:443?type=grpc&serviceName=svc&mode=multi#g")
	if opts, _ := grpc["grpc-opts"].(map[string]any); opts["grpc-service-name"] != "svc" || opts["_grpc-type"] != "multi" {
		t.Errorf("SS gRPC 不对: %v", grpc)
	}
	// 什么都没写的 SS 链接不多出字段
	plain := mustParse(t, "ss://"+userInfo+"@ss.example.com:8388?udp=1#p")
	for _, k := range []string{"tls", "network", "sni", "skip-cert-verify", "_extra"} {
		if _, has := plain[k]; has {
			t.Errorf("普通 SS 不该有 %s: %v", k, plain)
		}
	}
}
