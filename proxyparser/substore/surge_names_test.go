package substore

import (
	"strings"
	"testing"
)

// 上游 2a173b88「removes comment markers from Surge and Surfboard proxy names」。
var surgeNameCases = []struct{ in, want string }{
	{"HK=, #1 /=,/Backup ;VIP", "HK 1 Backup VIP"},
	{" // #JP", "JP"},
	{"JP#2//A;B / C", "JP#2//A;B / C"},
	{"#//;", "http example.com:443"},
	{"香港\u3000#01", "香港\u300001"}, // 全角空格后的 # 也是注释(JS 的 \s 含全角空格)
}

func TestSurgeSanitizesProxyNames(t *testing.T) {
	for _, tc := range surgeNameCases {
		got, err := NewSurgeProducer().ProduceOne(Proxy{"type": "http", "name": tc.in, "server": "example.com", "port": 443}, "", nil)
		if want := tc.want + "=http,example.com,443"; err != nil || got != want {
			t.Errorf("%q:\n got  %s (%v)\n want %s", tc.in, got, err, want)
		}
	}
}

// 整份 Surge 配置:组成员、规则目标、underlying-proxy 里引用的是原名,要换成清洗后的名字,否则引用不到节点
// (原来清洗 = , 时就已经对不上)。
func TestBuildCompleteSurgeConfigRenamesReferences(t *testing.T) {
	cfg := &ClashConfig{
		ProxyGroups: []ClashProxyGroup{
			{Name: "G", Type: "select", Proxies: []string{"HK=1", "#JP", "DIRECT"}},
			{Name: "Inner", Type: "select", Proxies: []string{"G", "#JP"}},
		},
		Rules: []string{"DOMAIN,a.com,HK=1", "MATCH,#JP"},
	}
	land := Proxy{"name": "Land", "type": "trojan", "server": "c.com", "port": 443, "password": "p", "underlying-proxy": "HK=1"}
	out, err := BuildCompleteSurgeConfig(cfg, []Proxy{
		{"name": "HK=1", "type": "trojan", "server": "a.com", "port": 443, "password": "p"},
		{"name": "#JP", "type": "trojan", "server": "b.com", "port": 443, "password": "p"},
		land,
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	proxies := strings.Join(confSection(out, "[Proxy]"), "\n")
	for _, want := range []string{"HK1=trojan,a.com,443", "JP=trojan,b.com,443", "Land=trojan,c.com,443", ",underlying-proxy=HK1"} {
		if !strings.Contains(proxies, want) {
			t.Errorf("[Proxy] 缺 %s:\n%s", want, proxies)
		}
	}
	groups := strings.Join(confSection(out, "[Proxy Group]"), "\n")
	if !strings.Contains(groups, "G = select, HK1, JP, DIRECT") || !strings.Contains(groups, "Inner = select, G, JP") {
		t.Errorf("组成员没换名:\n%s", groups)
	}
	rules := strings.Join(confSection(out, "[Rule]"), "\n")
	if !strings.Contains(rules, "DOMAIN,a.com,HK1") || !strings.Contains(rules, "FINAL,JP") {
		t.Errorf("规则目标没换名:\n%s", rules)
	}
	if strings.Contains(out, "HK=1") || strings.Contains(out, "#JP") {
		t.Errorf("不该再出现原名:\n%s", out)
	}
}

// dialer-proxy / underlying-proxy 指向改了名的节点时,输出的 underlying-proxy 跟着换成新名字。
func TestSurgeProduceRenamesDialerProxy(t *testing.T) {
	out, err := NewSurgeProducer().Produce([]Proxy{
		{"name": "Entry,1", "type": "trojan", "server": "a.com", "port": 443, "password": "p"},
		{"name": "Land", "type": "trojan", "server": "b.com", "port": 443, "password": "p", "dialer-proxy": "Entry,1"},
		{"name": "Land2", "type": "trojan", "server": "c.com", "port": 443, "password": "p", "underlying-proxy": "Entry,1"},
	}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := out.(string)
	if !strings.Contains(s, "Land=trojan,b.com,443,password=\"p\", underlying-proxy=Entry1") ||
		!strings.Contains(s, "Land2=trojan,c.com,443,password=\"p\",underlying-proxy=Entry1") {
		t.Fatalf("got:\n%s", s)
	}
}

func TestSurgeRenameRulePolicy(t *testing.T) {
	rename := map[string]string{"#A": "A", "B=1": "B1"}
	for in, want := range map[string]string{
		"DOMAIN,x.com,#A":                        "DOMAIN,x.com,A",
		"IP-CIDR,1.1.1.0/24, B=1,no-resolve":     "IP-CIDR,1.1.1.0/24,B1,no-resolve",
		"AND,((DOMAIN,x.com),(DST-PORT,443)),#A": "AND,((DOMAIN,x.com),(DST-PORT,443)),A",
		"FINAL,#A":                               "FINAL,A",
		"DOMAIN,x.com,DIRECT":                    "DOMAIN,x.com,DIRECT",
		"# DOMAIN,x.com,#A":                      "# DOMAIN,x.com,#A",
	} {
		if got := surgeRenameRulePolicy(in, rename); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
