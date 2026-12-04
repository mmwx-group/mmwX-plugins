package proxyparser

import (
	"strings"
	"testing"

	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

// hysteria2:// 与 mieru:// 链接一路解析到 Quantumult X 的一行(QX 1.9.0 起支持这两种协议)。
// 从前 QX producer 没有这两个分支,这类节点在 QX 订阅里整个消失。
func TestHysteria2AndMieruURIToQX(t *testing.T) {
	qx := substore.NewQXProducer()
	for _, c := range []struct {
		uri, want string
	}{
		{"hysteria2://pwd@example.com:443?sni=apple.com&insecure=1&obfs=salamander&obfs-password=obfskey&mport=20000-50000#hy2",
			"hysteria2=example.com:443,password=pwd,port-hopping=20000-50000,salamander-password=obfskey,tls-host=apple.com,tls-verification=false"},
		{"mieru://alice:s3cret@example.com:2999?transport=TCP&udp=0#我的节点",
			"mieru=example.com:2999,username=alice,password=s3cret"},
		{"mierus://a:b@1.2.3.4?port=20000-20100&profile=r&protocol=TCP",
			"mieru=1.2.3.4:20000,username=a,password=b"},
	} {
		node, err := Parse(c.uri)
		if err != nil {
			t.Fatalf("%s 解析失败: %v", c.uri, err)
		}
		out, err := qx.Produce([]substore.Proxy{substore.Proxy(node)}, "external", nil)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.TrimSpace(out.(string))
		if !strings.HasPrefix(got, c.want) {
			t.Fatalf("%s\n got  %s\n want 前缀 %s", c.uri, got, c.want)
		}
	}
}
