package substore

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// RFC 7748 §6.1 的 X25519 测试向量(Alice),不是真实密钥。
const (
	etTestPriv = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
	etTestPub  = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
)

func etProxy(fields map[string]interface{}) Proxy {
	p := Proxy{"name": "家里", "type": "easytier", "network-name": "home", "network-secret": "s",
		"peers": []interface{}{"tcp://192.0.2.10:11010"}}
	for k, v := range fields {
		if v == nil {
			delete(p, k)
			continue
		}
		p[k] = v
	}
	return p
}

func TestNormalizeEasyTier(t *testing.T) {
	in := etProxy(map[string]interface{}{
		"network-name": 12345, "peers": "tcp://192.0.2.10:11010, udp://192.0.2.11:11010",
		"ipv4": "10.144.0.2/24", "proxy-networks": []interface{}{"192.168.1.0/24"},
		"local-private-key": etTestPriv, "listeners": []interface{}{"tcp://0.0.0.0:11010"}, "no-listener": true,
		"server": "", "port": 0, "skip-cert-verify": true, "client-fingerprint": "chrome", "_mmwx-routes": "x",
	})
	got, err := NormalizeEasyTier(in)
	if err != nil {
		t.Fatal(err)
	}
	want := Proxy{"name": "家里", "type": "easytier", "network-name": "12345", "network-secret": "s",
		"peers": []string{"tcp://192.0.2.10:11010", "udp://192.0.2.11:11010"}, "ipv4": "10.144.0.2/24",
		"proxy-networks": []string{"192.168.1.0/24"}, "local-private-key": etTestPriv, "local-public-key": etTestPub,
		"listeners": []string{"tcp://0.0.0.0:11010"}, "_mmwx-routes": "x"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("得到 %v\n应为 %v", got, want)
	}
	if _, ok := in["local-public-key"]; ok || in["network-name"] != 12345 {
		t.Error("不该改传入的节点")
	}
	// 只监听、不主动连别人也合法
	if _, err := NormalizeEasyTier(etProxy(map[string]interface{}{"peers": nil, "no-listener": false})); err != nil {
		t.Errorf("no-listener: false 应当可用: %v", err)
	}
}

func TestNormalizeEasyTierRejects(t *testing.T) {
	for name, f := range map[string]map[string]interface{}{
		"没有名字":      {"name": nil},
		"没有网络名":     {"network-name": ""},
		"没有对端也不监听":  {"peers": nil},
		"对端不是地址":    {"peers": []interface{}{"192.0.2.10"}},
		"地址没有前缀":    {"ipv4": "10.144.0.2"},
		"IPv6 虚拟地址": {"ipv4": "fd00::2/64"},
		"网段写错":      {"proxy-networks": []interface{}{"192.168.1.0"}},
		"出口写错":      {"exit-nodes": []interface{}{"10.144.0.0/24"}},
		"只有公钥":      {"local-public-key": etTestPub},
		"私钥太短":      {"local-private-key": "AAAA"},
		"不是一对":      {"local-private-key": etTestPriv, "local-public-key": etTestPriv},
	} {
		if got, err := NormalizeEasyTier(etProxy(f)); err == nil {
			t.Errorf("%s:应当报错,得到 %v", name, got)
		}
	}
}

func TestClashMetaEasyTier(t *testing.T) {
	list := clashMetaExternal(t, []Proxy{
		etProxy(map[string]interface{}{"underlying-proxy": "HK", "ip-version": "prefer-v4", "_x": 1, "tls": true}),
		etProxy(map[string]interface{}{"name": "坏的", "network-name": nil}),
	}, false)
	if len(list) != 1 {
		t.Fatalf("应只剩 1 个节点: %v", list)
	}
	want := map[string]interface{}{"name": "家里", "type": "easytier", "network-name": "home", "network-secret": "s",
		"peers": []interface{}{"tcp://192.0.2.10:11010"}, "dialer-proxy": "HK", "ip-version": "ipv4-prefer"}
	if !reflect.DeepEqual(list[0], want) {
		t.Errorf("得到 %v\n应为 %v", list[0], want)
	}
}

// 只有 mihomo 认 EasyTier;其他格式里出现它,轻则多一个废节点,重则整份配置加载失败。
func TestEasyTierOnlyForMihomo(t *testing.T) {
	proxies := []Proxy{
		{"name": "SS-KEEP", "type": "ss", "server": "192.0.2.1", "port": 8388, "cipher": "aes-128-gcm", "password": "p"},
		etProxy(map[string]interface{}{"name": "ET-DROP", "network-name": "net-drop"}),
	}
	producers := []Producer{NewClashProducer(), NewSurfboardProducer(), NewURIProducer(), NewV2RayProducer(),
		NewShadowrocketProducer(), NewSurgeProducer(), NewSurgeMacProducer(), NewStashProducer(), NewQXProducer(),
		NewLoonProducer(), NewSingboxProducer(), NewEgernProducer(), NewShadowrocketTemplateProducer()}
	for _, p := range producers {
		name := fmt.Sprintf("%T", p)
		out, err := p.Produce(proxies, "", &ProduceOptions{FullConfig: map[string]interface{}{}})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		// Shadowrocket 模板版会留一行「# 已跳过 easytier: …」注释,不算输出
		s := regexp.MustCompile(`(?m)^\s*#.*$`).ReplaceAllString(fmt.Sprint(out), "")
		if strings.Contains(s, "ET-DROP") || strings.Contains(s, "net-drop") || strings.Contains(s, "easytier") {
			t.Errorf("%s 输出了 EasyTier 节点:\n%s", name, s)
		}
		if s == "" {
			t.Errorf("%s 把正常节点也丢了", name)
		}
	}
}
