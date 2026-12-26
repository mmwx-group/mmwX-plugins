package proxyparser

import (
	"reflect"
	"testing"

	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

// xwan:// 是妙妙屋自有协议的分享链接,写法同 hysteria2://。导出再解析,字段原样回来;mihomo 系的输出也带得全。
func TestXwanURIRoundTrip(t *testing.T) {
	proxy := substore.Proxy{
		"name": "美国 #1", "type": "xwan", "server": "us-a.example.com", "port": 443, "password": "p+w/d=@1", "udp": true,
		"sni": "www.example.com", "skip-cert-verify": true, "obfs": "salamander", "obfs-password": "o&p",
		"ports": "20000-30000", "hop-interval": 30,
		"tls-fingerprint": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
	}
	uri, err := substore.NewURIProducer().ProduceOne(proxy)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(uri)
	if err != nil {
		t.Fatalf("解析 %q 失败: %v", uri, err)
	}
	if !IsSupportedURI(uri) || !reflect.DeepEqual(back, map[string]any(proxy)) {
		t.Errorf("%s\n得到 %#v\n应为 %#v", uri, back, proxy)
	}
	if _, err := Parse("xwan://no-at-sign:443"); err == nil {
		t.Error("缺 @ 的链接应当报错")
	}

	out, err := substore.NewClashMetaProducer().Produce([]substore.Proxy{proxy}, "internal", nil)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := out.([]substore.Proxy)
	if len(list) != 1 || list[0]["fingerprint"] != proxy["tls-fingerprint"] || list[0]["ports"] != proxy["ports"] || list[0]["password"] != proxy["password"] {
		t.Errorf("mihomo 输出 %#v", out)
	}
}
