package substore

import (
	"strings"
	"testing"
)

func stashFullWithDNS(t *testing.T, dns map[string]interface{}, rules []interface{}, providers map[string]interface{}) string {
	t.Helper()
	full := map[string]interface{}{"proxy-groups": []interface{}{}, "rules": rules, "dns": dns}
	if providers != nil {
		full["rule-providers"] = providers
	}
	out, err := NewStashProducer().Produce([]Proxy{
		{"name": "a", "type": "ss", "server": "1.2.3.4", "port": 443, "cipher": "aes-256-gcm", "password": "p"},
	}, "full", &ProduceOptions{FullConfig: full})
	if err != nil {
		t.Fatal(err)
	}
	return out.(string)
}

func stashFakeIPFilterSection(out string) string {
	i := strings.Index(out, "  fake-ip-filter:\n")
	if i < 0 {
		return ""
	}
	rest := out[i+len("  fake-ip-filter:\n"):]
	var lines []string
	for _, l := range strings.Split(rest, "\n") {
		if !strings.HasPrefix(l, "    - ") {
			break
		}
		lines = append(lines, strings.TrimPrefix(l, "    - "))
	}
	return strings.Join(lines, "\n")
}

// 源配置里的 fake-ip-filter / fake-ip-range 原样下发,不再被写死的默认列表替换。
func TestStashFakeIPFilterFromConfig(t *testing.T) {
	out := stashFullWithDNS(t, map[string]interface{}{
		"nameserver":    []interface{}{"223.5.5.5"},
		"fake-ip-range": "198.18.0.1/16",
		"fake-ip-filter": []interface{}{
			"+.lan", " +.my-company.internal ", "", "geosite:cn,private", "it's.example.com",
		},
	}, []interface{}{"MATCH,DIRECT"}, nil)
	want := strings.Join([]string{
		"'+.lan'", "'+.my-company.internal'", "'geosite:cn'", "'geosite:private'", "'it''s.example.com'",
	}, "\n")
	if got := stashFakeIPFilterSection(out); got != want {
		t.Fatalf("fake-ip-filter 应原样下发(逗号集合拆开、单引号转义):\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(out, "+.stun.*.*") {
		t.Fatalf("有自定义列表时不该再写默认列表:\n%s", out)
	}
	if !strings.Contains(out, "  fake-ip-range: 198.18.0.1/16\n") {
		t.Fatalf("fake-ip-range 应下发:\n%s", out)
	}
}

// rule-set:<名字> 引用的规则集一并下发到 rule-providers;源配置里没有的规则集,这一条去掉。
func TestStashFakeIPFilterRuleSet(t *testing.T) {
	providers := map[string]interface{}{
		"real-ip": map[string]interface{}{"type": "http", "behavior": "domain", "format": "yaml",
			"url": "https://example.com/real-ip.yaml", "path": "./ruleset/real-ip.yaml"},
	}
	out := stashFullWithDNS(t, map[string]interface{}{
		"fake-ip-filter": []interface{}{"+.lan", "rule-set:real-ip", "rule-set:missing"},
	}, []interface{}{"MATCH,DIRECT"}, providers)
	if got := stashFakeIPFilterSection(out); got != "'+.lan'\n'rule-set:real-ip'" {
		t.Fatalf("不存在的规则集应去掉:\n%s", got)
	}
	if !strings.Contains(out, "rule-providers:\n  real-ip:\n") || !strings.Contains(out, "url: https://example.com/real-ip.yaml") {
		t.Fatalf("fake-ip-filter 引用的规则集应下发:\n%s", out)
	}
	if strings.Contains(out, "missing") {
		t.Fatalf("不存在的规则集不该凭空造一个:\n%s", out)
	}
}

// 没配 fake-ip-filter、或 mihomo 白名单模式(意思相反,Stash 没有)时用默认列表。
func TestStashFakeIPFilterDefaults(t *testing.T) {
	for name, dns := range map[string]map[string]interface{}{
		"absent":    {"nameserver": []interface{}{"223.5.5.5"}},
		"empty":     {"fake-ip-filter": []interface{}{}},
		"whitelist": {"fake-ip-filter-mode": "whitelist", "fake-ip-filter": []interface{}{"+.example.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			out := stashFullWithDNS(t, dns, []interface{}{"MATCH,DIRECT"}, nil)
			got := stashFakeIPFilterSection(out)
			if !strings.HasPrefix(got, "'+.stun.*.*'") || !strings.HasSuffix(got, "'*.msftconnecttest.com'") || strings.Contains(got, "example.com") {
				t.Fatalf("应是默认列表:\n%s", got)
			}
			if strings.Contains(out, "fake-ip-range") {
				t.Fatalf("没配 fake-ip-range 不该写:\n%s", out)
			}
		})
	}
	// blacklist 模式(mihomo 默认)照常下发
	out := stashFullWithDNS(t, map[string]interface{}{"fake-ip-filter-mode": "blacklist", "fake-ip-filter": []interface{}{"+.lan"}},
		[]interface{}{"MATCH,DIRECT"}, nil)
	if got := stashFakeIPFilterSection(out); got != "'+.lan'" {
		t.Fatalf("blacklist 模式应原样下发: %s", got)
	}
}
