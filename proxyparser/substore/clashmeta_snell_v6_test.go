package substore

import (
	"reflect"
	"strings"
	"testing"
)

func snellProxy(name string, fields map[string]interface{}) Proxy {
	p := Proxy{"type": "snell", "name": name, "server": "snell.example.com", "port": 44046}
	for k, v := range fields {
		if v == nil {
			delete(p, k)
			continue
		}
		p[k] = v
	}
	return p
}

// ⑩ mihomo 的 Snell:v1–v6;v6 的 PSK 12–255 字节、mode 只能 default / unshaped / unsafe-raw、
// 不能用 http / tls 混淆;v6 以下删 mode(上游 e043346d)
func TestClashMetaSnellV6(t *testing.T) {
	var all []Proxy
	for v := 1; v <= 7; v++ {
		all = append(all, snellProxy("v"+string(rune('0'+v)), map[string]interface{}{"psk": "snell-test-psk", "version": v, "udp": true}))
	}
	var kept []string
	for _, p := range clashMetaInternal(t, all, false) {
		kept = append(kept, p["name"].(string))
	}
	if want := []string{"v1", "v2", "v3", "v4", "v5", "v6"}; !reflect.DeepEqual(kept, want) {
		t.Errorf("保留的版本 %v,应为 %v", kept, want)
	}

	// 上游 'filters invalid Mihomo Snell v6 settings and removes mode from older versions'
	base := map[string]interface{}{"version": "6", "mode": "unshaped", "psk": "snell-test-psk"}
	var cases []Proxy
	for i, extra := range []map[string]interface{}{
		{"mode": "unknown"},
		{"obfs-opts": map[string]interface{}{"mode": "http"}},
		{"obfs-opts": map[string]interface{}{"mode": "tls"}},
		{"psk": strings.Repeat("x", 11)},
		{"psk": strings.Repeat("x", 256)},
		{"psk": strings.Repeat("x", 255)},
		{"version": 5},
	} {
		fields := map[string]interface{}{}
		for k, v := range base {
			fields[k] = v
		}
		for k, v := range extra {
			fields[k] = v
		}
		cases = append(cases, snellProxy("Snell "+string(rune('0'+i)), fields))
	}
	var got [][3]interface{}
	for _, p := range clashMetaInternal(t, cases, false) {
		got = append(got, [3]interface{}{p["name"], p["version"], p["mode"]})
	}
	if want := [][3]interface{}{{"Snell 5", 6, "unshaped"}, {"Snell 6", 5, nil}}; !reflect.DeepEqual(got, want) {
		t.Errorf("得到 %v,应为 %v", got, want)
	}

	// 上游 'validates legacy Mihomo Snell options and handles the default version'
	legacy := []Proxy{
		snellProxy("default", map[string]interface{}{"psk": "short", "udp": true, "obfs-opts": map[string]interface{}{"mode": "http"}}),
		snellProxy("zero", map[string]interface{}{"psk": "short", "udp": true, "version": 0, "obfs-opts": map[string]interface{}{"mode": "tls"}}),
		snellProxy("v5", map[string]interface{}{"psk": "short", "udp": true, "version": " 5 ", "obfs-opts": map[string]interface{}{"mode": "http"}}),
		snellProxy("invalid obfs", map[string]interface{}{"psk": "short", "udp": true, "version": 5, "obfs-opts": map[string]interface{}{"mode": "unknown"}}),
		snellProxy("invalid obfs options", map[string]interface{}{"psk": "short", "udp": true, "version": 4, "obfs-opts": "http"}),
		snellProxy("missing PSK", map[string]interface{}{"udp": true, "version": 3}),
	}
	got = nil
	for _, p := range clashMetaExternal(t, legacy, false) {
		got = append(got, [3]interface{}{p["name"], p["version"], p["udp"]})
	}
	if want := [][3]interface{}{{"default", nil, nil}, {"zero", float64(0), nil}, {"v5", float64(5), true}}; !reflect.DeepEqual(got, want) {
		t.Errorf("得到 %v,应为 %v", got, want)
	}

	// v6 的混淆 shadow-tls / restls / jls 与 mode 原样输出;PSK 按 UTF-8 字节算(4 个汉字 = 12 字节)
	v6 := snellProxy("v6", map[string]interface{}{"version": 6, "psk": "测试密码", "mode": "unsafe-raw", "udp": true,
		"obfs-opts": map[string]interface{}{"mode": "jls", "host": "mask.example.com", "username": "u", "password": "p"}})
	out := clashMetaInternal(t, []Proxy{v6}, false)
	if len(out) != 1 || out[0]["mode"] != "unsafe-raw" || out[0]["udp"] != true || GetString(GetMap(out[0], "obfs-opts"), "mode") != "jls" {
		t.Errorf("v6 应原样输出: %v", out)
	}
	// 带 include-unsupported-proxy 时不过滤
	if out := clashMetaInternal(t, []Proxy{snellProxy("v7", map[string]interface{}{"psk": "x", "version": 7})}, true); len(out) != 1 {
		t.Errorf("include-unsupported-proxy 时应保留: %v", out)
	}
}
