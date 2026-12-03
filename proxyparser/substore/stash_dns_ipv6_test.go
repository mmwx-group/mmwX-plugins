package substore

import (
	"strings"
	"testing"
)

// dns.ipv6: false 要下发给 Stash(同名同义,只有 false 才起作用);true / 没写都不写这一行。
func TestStashDNSIPv6(t *testing.T) {
	cases := []struct {
		name string
		dns  map[string]interface{}
		want bool
	}{
		{"false", map[string]interface{}{"nameserver": []interface{}{"223.5.5.5"}, "ipv6": false}, true},
		{"true", map[string]interface{}{"nameserver": []interface{}{"223.5.5.5"}, "ipv6": true}, false},
		{"没写", map[string]interface{}{"nameserver": []interface{}{"223.5.5.5"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := stashFullWithDNS(t, c.dns, []interface{}{"MATCH,DIRECT"}, nil)
			i := strings.Index(out, "\ndns:\n")
			if i < 0 {
				t.Fatalf("没有 dns 段:\n%s", out)
			}
			if got := strings.Contains(out[i:], "\n  ipv6: false\n"); got != c.want {
				t.Fatalf("dns.ipv6: false 下发 = %v, want %v:\n%s", got, c.want, out[i:])
			}
		})
	}
}
