package substore

import (
	"fmt"
	"regexp"
	"strings"
)

// surgeXHTTPFields Surge / Surfboard 的 xhttp-<参数> 与 mihomo xhttp-opts 字段的对照
// (上游 surge-xhttp.js 的 SURGE_XHTTP_FIELDS,a032bc1e),按这个顺序输出。
var surgeXHTTPFields = []struct{ key, path string }{
	{"path", "path"},
	{"host", "host"},
	{"mode", "mode"},
	{"padding-bytes", "x-padding-bytes"},
	{"padding-obfs", "x-padding-obfs-mode"},
	{"padding-key", "x-padding-key"},
	{"padding-header", "x-padding-header"},
	{"padding-placement", "x-padding-placement"},
	{"padding-method", "x-padding-method"},
	{"uplink-method", "uplink-http-method"},
	{"session-placement", "session-placement"},
	{"session-key", "session-key"},
	{"session-table", "session-table"},
	{"session-length", "session-length"},
	{"seq-placement", "seq-placement"},
	{"seq-key", "seq-key"},
	{"uplink-data-placement", "uplink-data-placement"},
	{"uplink-data-key", "uplink-data-key"},
	{"uplink-chunk-size", "uplink-chunk-size"},
	{"no-grpc-header", "no-grpc-header"},
	{"max-each-post-bytes", "sc-max-each-post-bytes"},
	{"min-posts-interval", "sc-min-posts-interval-ms"},
	{"xmux-max-concurrency", "reuse-settings.max-concurrency"},
	{"xmux-max-connections", "reuse-settings.max-connections"},
	{"xmux-max-reuse-times", "reuse-settings.c-max-reuse-times"},
	{"xmux-max-request-times", "reuse-settings.h-max-request-times"},
	{"xmux-max-reusable-secs", "reuse-settings.h-max-reusable-secs"},
	{"xmux-keep-alive", "reuse-settings.h-keep-alive-period"},
}

// xhttpFieldValue 取 xhttp-opts 里的值;host 优先 xhttp-opts.host,没有再看 headers 里的 Host(不分大小写)。
func xhttpFieldValue(xhttp map[string]interface{}, headers map[string]interface{}, key, path string) interface{} {
	if key == "host" {
		if h := xhttp["host"]; h != nil {
			return h
		}
		for _, k := range surgeSortedKeys(headers) {
			if strings.EqualFold(k, "host") {
				return headers[k]
			}
		}
		return nil
	}
	v, _ := GetValue(xhttp, path)
	return v
}

var (
	surgeXHTTPQuoteRegex     = regexp.MustCompile(`[,'\s]`)
	surgeXHTTPHeaderKeyRegex = regexp.MustCompile(`[,="':|\r\n]`)
)

// surgeAppendXHTTP 写 Surge VLESS 的 XHTTP 参数(上游 appendXhttpParams)。
// 单条 Surge 策略表达不了独立的下行(download-settings),这种节点跳过。
func surgeAppendXHTTP(result *Result, proxy Proxy) error {
	xhttp := surgeAnyMap(proxy["xhttp-opts"])
	if xhttp["download-settings"] != nil {
		return fmt.Errorf("VLESS XHTTP download-settings are unsupported")
	}

	result.Append(",xhttp=true")
	headers := surgeAnyMap(xhttp["headers"])
	for _, f := range surgeXHTTPFields {
		raw := xhttpFieldValue(xhttp, headers, f.key, f.path)
		if raw == nil {
			continue
		}
		rawText := fmt.Sprint(raw)
		value := stripSurgeQuotes(rawText)
		// session-table 的空串有意义(显式清空),其余空值不写
		if value == "" && f.key != "session-table" {
			continue
		}
		if strings.ContainsAny(rawText, "\r\n") || strings.Contains(value, `"`) {
			return fmt.Errorf("VLESS xhttp-%s contains unsupported characters", f.key)
		}
		param := value
		if value == "" || surgeXHTTPQuoteRegex.MatchString(value) {
			param = quoteSurgeValue(value)
		}
		result.Append(",xhttp-" + f.key + "=" + param)
	}

	// 其余请求头写成 xhttp-headers="K:"v"|K2:"v2""(Host 已经单独写了)
	var parts []string
	for _, k := range surgeSortedKeys(headers) {
		v := headers[k]
		if strings.EqualFold(k, "host") {
			continue
		}
		if surgeXHTTPHeaderKeyRegex.MatchString(k) || (v != nil && strings.ContainsAny(fmt.Sprint(v), "\r\n")) {
			return fmt.Errorf("VLESS xhttp-headers contain unsupported characters")
		}
		if strings.TrimSpace(k) == "" || v == nil {
			continue
		}
		parts = append(parts, k+":"+quoteSurgeValue(fmt.Sprint(v)))
	}
	if len(parts) > 0 {
		result.Append(",xhttp-headers=" + quoteSurgeValue(strings.Join(parts, "|")))
	}
	return nil
}
