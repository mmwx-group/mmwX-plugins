package substore

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// 2026-12 跟上游 Sub-Store 同步的 producer 行为(用例大多译自上游 backend/src/test/proxy-producers)。

func clashMetaInternal(t *testing.T, proxies []Proxy, includeUnsupported bool) []Proxy {
	t.Helper()
	out, err := NewClashMetaProducer().Produce(proxies, "internal", &ProduceOptions{IncludeUnsupportedProxy: includeUnsupported})
	if err != nil {
		t.Fatal(err)
	}
	return out.([]Proxy)
}

// clashMetaExternal 对外输出(proxies: 每行一个 JSON)读回成 map。
func clashMetaExternal(t *testing.T, proxies []Proxy, includeUnsupported bool) []map[string]interface{} {
	t.Helper()
	out, err := NewClashMetaProducer().Produce(proxies, "external", &ProduceOptions{IncludeUnsupportedProxy: includeUnsupported})
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]interface{}
	for _, line := range strings.Split(out.(string), "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "- ")
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		list = append(list, m)
	}
	return list
}

// HTTPUpgrade 的 ws-opts 对 mihomo 输出时:path 的 ?ed= 换成 fast-open,删掉 ws 早数据字段与内部字段;不改调用方的节点
func TestClashMetaHTTPUpgradeWSOpts(t *testing.T) {
	wsOpts := map[string]interface{}{"path": "/up?ed=2048", "v2ray-http-upgrade": true,
		"headers": map[string]interface{}{"Host": "h.example.com"}, "early-data-header-name": "X-Up", "max-early-data": 1}
	src := Proxy{"name": "up", "type": "vless", "server": "a.example.com", "port": 443, "uuid": "u", "tls": true,
		"network": "ws", "ws-opts": wsOpts}
	list := clashMetaExternal(t, []Proxy{src}, false)
	got, _ := list[0]["ws-opts"].(map[string]interface{})
	want := map[string]interface{}{"path": "/up", "v2ray-http-upgrade": true, "v2ray-http-upgrade-fast-open": true,
		"headers": map[string]interface{}{"Host": "h.example.com"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ws-opts = %v\n应为 %v", got, want)
	}
	if wsOpts["path"] != "/up?ed=2048" || wsOpts["max-early-data"] != 1 {
		t.Errorf("调用方的节点被改了: %v", wsOpts)
	}

	// 解析时已经取出来的早数据(_v2ray-http-upgrade-ed)对外不输出,内部输出保留
	parsed := Proxy{"name": "up", "type": "vless", "server": "a.example.com", "port": 443, "uuid": "u", "network": "ws",
		"ws-opts": map[string]interface{}{"path": "/up", "v2ray-http-upgrade": true, "v2ray-http-upgrade-fast-open": true, "_v2ray-http-upgrade-ed": "1024"}}
	if ext := clashMetaExternal(t, []Proxy{parsed}, false)[0]["ws-opts"].(map[string]interface{}); ext["_v2ray-http-upgrade-ed"] != nil || ext["v2ray-http-upgrade-fast-open"] != true {
		t.Errorf("对外: %v", ext)
	}
	if in := GetMap(clashMetaInternal(t, []Proxy{parsed}, false)[0], "ws-opts"); in["_v2ray-http-upgrade-ed"] != "1024" {
		t.Errorf("内部输出应保留: %v", in)
	}
}

// URI VMess 的 h2 把所有 host 都写上(上游 'keeps every h2 host in URI VMess links')
func TestURIVMessH2AllHosts(t *testing.T) {
	uri := produceURI(t, Proxy{"type": "vmess", "name": "URI VMess H2", "server": "vmess.example.com", "port": 443,
		"uuid": "u", "alterId": 0, "cipher": "auto", "tls": true, "network": "h2",
		"h2-opts": map[string]interface{}{"path": "/h2", "host": []interface{}{"a.example.com", "b.example.com"}}})
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, "vmess://"))
	var cfg map[string]interface{}
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg["host"] != "a.example.com,b.example.com" || cfg["path"] != "/h2" {
		t.Fatalf("%s (%v)", raw, err)
	}
}

// URI AnyTLS 的密码要编码(上游 'percent-encodes the URI AnyTLS password')
func TestURIAnyTLSPasswordEncoded(t *testing.T) {
	uri := produceURI(t, Proxy{"type": "anytls", "name": "URI AnyTLS Password", "server": "anytls.example.com", "port": 443,
		"password": "p@ss:w/rd#1?", "sni": "anytls.example.com"})
	mustContain(t, uri, "anytls://p%40ss%3Aw%2Frd%231%3F@anytls.example.com:443")
}

// SS 的 extra:XHTTP 传输或 REALITY 都输出,其他传输不输出(上游 d8fc0e69)
func TestURIShadowsocksExtra(t *testing.T) {
	extra := `{"xmux":{"maxConcurrency":8},"headers":{"X-Test":"a+b=c&d#e"}}`
	base := func(fields Proxy) Proxy {
		p := Proxy{"type": "ss", "name": "SS", "server": "ss.example.com", "port": 443, "cipher": "aes-128-gcm",
			"password": "pw", "_extra": extra}
		for k, v := range fields {
			p[k] = v
		}
		return p
	}
	for _, c := range []struct {
		proxy Proxy
		want  bool
	}{
		{base(Proxy{"network": "xhttp", "tls": true, "xhttp-opts": map[string]interface{}{"path": "/x"}}), true},
		{base(Proxy{"reality-opts": map[string]interface{}{"public-key": "PK"}}), true},
		{base(Proxy{"network": "ws", "ws-opts": map[string]interface{}{"path": "/ws"}}), false},
	} {
		uri := produceURI(t, c.proxy)
		u, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		if got := u.Query().Get("extra"); (got == extra) != c.want || (!c.want && got != "") {
			t.Errorf("%s: extra = %q", uri, got)
		}
	}
}

// VLESS HTTPUpgrade 的早数据写回 path,自定义请求头写 eh
func TestURIVlessHTTPUpgradeEarlyData(t *testing.T) {
	uri := produceURI(t, Proxy{"type": "vless", "name": "up", "server": "a.example.com", "port": 443, "uuid": "u", "tls": true,
		"network": "ws", "ws-opts": map[string]interface{}{"path": "/upgrade?a=1", "v2ray-http-upgrade": true,
			"v2ray-http-upgrade-fast-open": true, "_v2ray-http-upgrade-ed": "1024", "early-data-header-name": "X-Up"}})
	u, _ := url.Parse(uri)
	q := u.Query()
	if q.Get("type") != "httpupgrade" || q.Get("path") != "/upgrade?a=1&ed=1024" || q.Get("eh") != "X-Up" {
		t.Errorf("%s", uri)
	}
	// 开了早数据但没记长度:用 2560(上游默认)
	uri = produceURI(t, Proxy{"type": "vless", "name": "up", "server": "a.example.com", "port": 443, "uuid": "u",
		"network": "ws", "ws-opts": map[string]interface{}{"v2ray-http-upgrade": true, "v2ray-http-upgrade-fast-open": true}})
	if u, _ := url.Parse(uri); u.Query().Get("path") != "/?ed=2560" {
		t.Errorf("%s", uri)
	}
}

// XHTTP 接收缓冲:主连接写进 extra,下行不沿用主连接
func TestURIXHTTPReceiveWindow(t *testing.T) {
	uri := produceURI(t, Proxy{"type": "vless", "name": "x", "server": "x.example.com", "port": 443, "uuid": "u", "tls": true,
		"network": "xhttp", "xhttp-opts": map[string]interface{}{"mode": "stream-up", "max-receive-buffer-per-stream": 8388608,
			"download-settings": map[string]interface{}{"server": "d.example.com"}}})
	u, _ := url.Parse(uri)
	var extra map[string]interface{}
	if err := json.Unmarshal([]byte(u.Query().Get("extra")), &extra); err != nil {
		t.Fatal(err)
	}
	if extra["maxReceiveBufferPerStream"] != float64(8388608) {
		t.Errorf("主连接: %v", extra)
	}
	xs := extra["downloadSettings"].(map[string]interface{})["xhttpSettings"].(map[string]interface{})
	if _, has := xs["maxReceiveBufferPerStream"]; has {
		t.Errorf("下行不该沿用: %v", xs)
	}
	for _, bad := range []interface{}{-1, 1.5, 2147483648, "1-1024", false} {
		if _, ok := xhttpReceiveWindow(bad); ok {
			t.Errorf("%v 不合法", bad)
		}
	}
}
