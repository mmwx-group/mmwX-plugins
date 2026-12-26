package substore

import (
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// 支持表逐格与真实 producer 的输出对账:producer 新支持(或不再支持)某个协议而忘了改表,这里会挂。
func TestUnsupportedProtocolsMatchProducers(t *testing.T) {
	const uuid, key = "b831381d-6324-4d53-ad4f-8cda48b30811", "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	samples := map[string]Proxy{
		"ss":        {"cipher": "aes-128-gcm", "password": "p"},
		"ssr":       {"cipher": "aes-256-cfb", "password": "p", "protocol": "origin", "obfs": "plain"},
		"vmess":     {"uuid": uuid, "alterId": 0, "cipher": "auto", "tls": true, "sni": "a.com"},
		"vless":     {"uuid": uuid, "network": "tcp", "tls": true, "sni": "a.com"},
		"trojan":    {"password": "p", "sni": "a.com", "tls": true},
		"hysteria2": {"password": "p", "sni": "a.com", "tls": true},
		"tuic":      {"uuid": uuid, "password": "p", "sni": "a.com", "alpn": []interface{}{"h3"}, "tls": true},
		"anytls":    {"password": "p", "sni": "a.com", "tls": true},
		"snell":     {"psk": "p", "version": 4},
		"mieru":     {"username": "u", "password": "p", "transport": "TCP"},
		"miu":       {"psk": "p", "sni": "a.com", "tls": true},
		"naive":     {"username": "u", "password": "p", "sni": "a.com", "udp-over-tcp": true},
		"xwan":      {"password": "p", "sni": "a.com", "tls": true},
		"wireguard": {"private-key": key, "public-key": key, "ip": "10.0.0.2", "allowed-ips": []interface{}{"0.0.0.0/0"}},
		"ssh":       {"username": "u", "password": "p"},
		"socks5":    {"username": "u", "password": "p"},
		"http":      {"username": "u", "password": "p"},
	}
	for _, client := range DeliverableClients {
		var producers []Producer
		switch client {
		case "meowx", "clash": // 原样 YAML,不经 producer
			if len(UnsupportedProtocols(client)) != 0 {
				t.Errorf("%s 不该有不支持的协议", client)
			}
			continue
		case "shadowrocket":
			producers = []Producer{NewShadowrocketProducer()}
		case "surge":
			producers = []Producer{NewSurgeProducer(), NewSurgeMacProducer()}
		default:
			p, err := NewProducerFactory().GetProducer(client)
			if err != nil {
				t.Fatal(err)
			}
			producers = []Producer{p}
		}
		unsupported := protocolSet(UnsupportedProtocols(client))
		for _, producer := range producers {
			for _, proto := range DeliverableProtocols {
				sample, ok := samples[proto]
				if !ok {
					t.Fatalf("%s 没有样本节点", proto)
				}
				node := Proxy{"name": "NODEXYZ", "type": proto, "server": "9.8.7.6", "port": 443, "udp": true}
				for k, v := range sample {
					node[k] = v
				}
				out, err := producer.Produce([]Proxy{node}, "", &ProduceOptions{SurgeVLESS: true, FullConfig: map[string]interface{}{}})
				got := err == nil && strings.Contains(decodeAll(fmt.Sprintf("%s", out)), "NODEXYZ")
				if got == unsupported[proto] {
					t.Errorf("%s(%T)输出 %s = %v,与支持表不一致(err=%v)", client, producer, proto, got, err)
				}
			}
		}
	}
}

// decodeAll 把 base64 订阅、ssr:// 与 vmess:// 里的 base64 解开,好找节点名。
func decodeAll(s string) string {
	dec := func(x string) string {
		x = strings.TrimRight(strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimSpace(x)), "=")
		b, err := base64.RawStdEncoding.DecodeString(x)
		if err != nil {
			return ""
		}
		return string(b)
	}
	if d := dec(s); d != "" {
		s = d
	}
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "://"); i > 0 {
			d := dec(line[i+3:])
			s += "\n" + d
			if j := strings.Index(d, "remarks="); j >= 0 {
				s += "\n" + dec(strings.SplitN(d[j+8:], "&", 2)[0])
			}
		}
	}
	return s
}

func excludeYAML(t *testing.T, in string, protocols ...string) (map[string]any, int) {
	t.Helper()
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(in), &root); err != nil {
		t.Fatal(err)
	}
	n := ExcludeProtocolsFromClashDoc(root.Content[0], protocols)
	out, err := yaml.Marshal(&root)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(out, &m); err != nil {
		t.Fatalf("输出不是合法 YAML: %v\n%s", err, out)
	}
	return m, n
}

func names(list any) (out []string) {
	for _, x := range list.([]any) {
		out = append(out, x.(map[string]any)["name"].(string))
	}
	return
}

func groupMembers(m map[string]any, name string) []any {
	for _, g := range m["proxy-groups"].([]any) {
		if g := g.(map[string]any); g["name"] == name {
			l, _ := g["proxies"].([]any)
			return l
		}
	}
	return nil
}

const excludeSample = `
proxies:
  - {name: A, type: vless, server: a, port: 1}
  - {name: B, type: ss, server: b, port: 1}
  - {name: 落地1, type: ss, server: c, port: 1, dialer-proxy: A}
  - {name: 落地2, type: trojan, server: d, port: 1, dialer-proxy: 中转}
  - {name: 落地3, type: trojan, server: e, port: 1, dialer-proxy: 混合}
  - {name: 美国, type: vless, server: f, port: 1}
proxy-groups:
  - {name: 选择, type: select, proxies: [A, 仅VLESS, B]}
  - {name: 仅VLESS, type: select, proxies: [A, 美国]}
  - {name: 中转, type: url-test, proxies: [A]}
  - {name: 混合, type: url-test, proxies: [A, B]}
  - {name: 美国组, type: select, include-all: true, filter: 美国}
  - {name: 全部, type: select, include-all: true}
  - {name: 集合, type: select, proxies: [A], use: [p1]}
  - {name: 本来就空, type: select, include-all: true, filter: 火星}
rules:
  - DOMAIN,x.com,A
  - AND,((NETWORK,udp),(DST-PORT,443)),A
  - IP-CIDR,1.1.1.1/32,B,no-resolve
  - DOMAIN,A,选择
  - MATCH,A
sub-rules:
  s1: ["DOMAIN,y.com,A", "MATCH,选择"]
`

func TestExcludeProtocolsFromClashDoc(t *testing.T) {
	m, n := excludeYAML(t, excludeSample, "vless")
	if n != 4 {
		t.Fatalf("去掉 %d 个,应为 4(A、美国、前置没了的落地1 与落地2)", n)
	}
	if got := names(m["proxies"]); !reflect.DeepEqual(got, []string{"B", "落地3"}) {
		t.Fatalf("剩下的节点: %v", got)
	}
	for name, want := range map[string][]any{
		"选择": {"仅VLESS", "B"}, "仅VLESS": {"REJECT"}, "中转": {"REJECT"}, "混合": {"B"},
		"美国组": {"REJECT"}, "全部": nil, "集合": nil, "本来就空": nil,
	} {
		got := groupMembers(m, name)
		if len(got) == 0 && len(want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("分组 %s = %v,应为 %v", name, got, want)
		}
	}
	if want := []any{"IP-CIDR,1.1.1.1/32,B,no-resolve", "DOMAIN,A,选择", "MATCH,REJECT"}; !reflect.DeepEqual(m["rules"], want) {
		t.Errorf("规则 = %v", m["rules"])
	}
	if want := []any{"MATCH,选择"}; !reflect.DeepEqual(m["sub-rules"].(map[string]any)["s1"], want) {
		t.Errorf("子规则 = %v", m["sub-rules"])
	}
}

func TestExcludeProtocolsNoop(t *testing.T) {
	for _, protocols := range [][]string{nil, {"wireguard"}} {
		var a any
		_ = yaml.Unmarshal([]byte(excludeSample), &a)
		m, n := excludeYAML(t, excludeSample, protocols...)
		if n != 0 || !reflect.DeepEqual(any(m), a) {
			t.Errorf("排除 %v 时不该有改动", protocols)
		}
	}
}

// 重名节点还留着一个时,引用不动;合并键(<<)写法的节点与分组也要认。
func TestExcludeProtocolsDuplicateNameAndMergeKeys(t *testing.T) {
	m, n := excludeYAML(t, `
base: &b {type: vless, server: s, port: 1}
g: &g {type: select, proxies: [V]}
proxies:
  - {name: X, type: vless, server: a, port: 1}
  - {name: X, type: ss, server: b, port: 1}
  - {<<: *b, name: V}
proxy-groups:
  - {name: G1, type: select, proxies: [X]}
  - {<<: *g, name: G2}
  - {<<: *g, name: G3}
rules: ["MATCH,X"]
`, "vless")
	if n != 2 || !reflect.DeepEqual(groupMembers(m, "G1"), []any{"X"}) || !reflect.DeepEqual(m["rules"], []any{"MATCH,X"}) {
		t.Fatalf("n=%d m=%v", n, m)
	}
	for _, g := range []string{"G2", "G3"} {
		if got := groupMembers(m, g); !reflect.DeepEqual(got, []any{"REJECT"}) {
			t.Errorf("%s = %v", g, got)
		}
	}
}

func TestExcludeProtocolsList(t *testing.T) {
	proxies := []map[string]any{
		{"name": "A", "type": "vless"}, {"name": "B", "type": "socks"},
		{"name": "C", "type": "ss", "dialer-proxy": "组"}, {"name": "D", "type": "ss", "dialer-proxy": "C"},
		{"name": "E", "type": "ss", "dialer-proxy": "外面的组"},
	}
	groups := []map[string]any{{"name": "组", "proxies": []string{"A"}}}
	got := ExcludeProtocols(proxies, groups, []string{"vless", "socks5"})
	if len(got) != 1 || got[0]["name"] != "E" {
		t.Fatalf("剩下 %v,应只有 E(C、D 的前置没了)", got)
	}
	if got := ExcludeProtocols(proxies, groups, nil); len(got) != 5 {
		t.Fatalf("没有排除项时应原样返回,得到 %d 个", len(got))
	}
}
