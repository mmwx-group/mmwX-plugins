package substore

import (
	"fmt"
	"sort"
	"strings"
)

// NaiveProxy 各客户端的字段写法不同,这里统一换算(对齐上游 Sub-Store 的 naive.js):
//   - mihomo:protocol: https / quic / http,extra-headers 是一段用 CRLF 分行的字符串;
//   - Stash:quic: true / false,extra-headers 是字典;
//   - sing-box:quic: true,extra_headers 是字典。

// naiveProtocol 节点走哪种传输;没写 protocol 时看 quic 开关,默认 https。
func naiveProtocol(proxy Proxy) string {
	if p := strings.ToLower(strings.TrimSpace(GetString(proxy, "protocol"))); p != "" {
		return p
	}
	if GetBool(proxy, "quic") {
		return "quic"
	}
	return "https"
}

func supportsMihomoNaive(proxy Proxy) bool {
	switch naiveProtocol(proxy) {
	case "https", "quic", "http":
		return true
	}
	return false
}

// parseNaiveHeaders 把字典或「名: 值」分行的字符串都换成字典。
func parseNaiveHeaders(raw interface{}) map[string]interface{} {
	switch v := raw.(type) {
	case map[string]interface{}:
		return v
	case string:
		out := map[string]interface{}{}
		for _, line := range strings.Split(v, "\n") {
			name, value, ok := strings.Cut(line, ":")
			if name = strings.TrimSpace(name); ok && name != "" {
				out[name] = strings.TrimSpace(value)
			}
		}
		return out
	}
	return nil
}

// FormatNaiveHeaders 换成 mihomo 要的 CRLF 分行字符串。名字或值里带换行的丢掉,免得多拼出一个头。
func FormatNaiveHeaders(raw interface{}) string {
	headers := parseNaiveHeaders(raw)
	lines := make([]string, 0, len(headers))
	for name, value := range headers {
		if list, ok := value.([]interface{}); ok {
			if len(list) == 0 {
				continue
			}
			value = list[0]
		}
		text := fmt.Sprint(value)
		if value == nil || name == "" || strings.ContainsAny(name, ":\r\n") || strings.ContainsAny(text, "\r\n") {
			continue
		}
		lines = append(lines, name+": "+text)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\r\n")
}

// normalizeNaiveForMihomo 就地换成 mihomo 的写法,去掉它不认的字段。
func normalizeNaiveForMihomo(proxy Proxy) {
	proxy["protocol"] = naiveProtocol(proxy)
	if IsPresent(proxy, "extra-headers") {
		if s := FormatNaiveHeaders(proxy["extra-headers"]); s != "" {
			proxy["extra-headers"] = s
		} else {
			delete(proxy, "extra-headers")
		}
	}
	for _, key := range []string{"quic", "quic-congestion-control", "congestion-controller",
		"skip-cert-verify", "client-fingerprint", "alpn", "network"} {
		delete(proxy, key)
	}
}

// normalizeNaiveForStash 就地换成 Stash 的写法。
func normalizeNaiveForStash(proxy Proxy) {
	proxy["quic"] = naiveProtocol(proxy) == "quic"
	delete(proxy, "protocol")
	if cc := GetString(proxy, "quic-congestion-control"); cc != "" && !IsPresent(proxy, "congestion-controller") {
		proxy["congestion-controller"] = cc
	}
	delete(proxy, "quic-congestion-control")
	if IsPresent(proxy, "extra-headers") {
		if h := parseNaiveHeaders(proxy["extra-headers"]); len(h) > 0 {
			proxy["extra-headers"] = h
		} else {
			delete(proxy, "extra-headers")
		}
	}
}
