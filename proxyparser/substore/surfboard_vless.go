package substore

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Surfboard 的 VLESS(上游 b90aab77)与 HTTP/2 CONNECT(上游 bf6e39a0)。

var surfboardQuoteRegex = regexp.MustCompile(`[,;"'\s\\]`)

// surfboardValueText 取值转成字符串;数组按 JS 的 String() 用逗号连起来(alpn)。
func surfboardValueText(v interface{}) string {
	switch t := v.(type) {
	case []string:
		return strings.Join(t, ",")
	case []interface{}:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = fmt.Sprint(x)
		}
		return strings.Join(parts, ",")
	}
	return fmt.Sprint(v)
}

// surfboardAppendValue 写 ,key=value;值为 nil 不写,空串或含 , ; 引号 空白 反斜杠时加引号并转义。
func surfboardAppendValue(result *Result, key string, v interface{}) {
	if v == nil {
		return
	}
	text := surfboardValueText(v)
	if text == "" || surfboardQuoteRegex.MatchString(text) {
		text = quoteProxyValue(text)
	}
	result.Append("," + key + "=" + text)
}

// surfboardVlessHeaders 请求头写成 K:v|K2:v2;名字或值里有 | 写不出来,节点跳过。skipHost 时去掉 Host(XHTTP 单独写)。
// 没有可写的返回 nil。
func surfboardVlessHeaders(headers map[string]interface{}, skipHost bool) (interface{}, error) {
	var entries []string
	for _, k := range surgeSortedKeys(headers) {
		v := headers[k]
		if v == nil || (skipHost && strings.EqualFold(k, "host")) {
			continue
		}
		text := fmt.Sprint(v)
		if strings.Contains(k, "|") || strings.Contains(text, "|") {
			return nil, fmt.Errorf(`VLESS header names and values cannot contain "|"`)
		}
		entries = append(entries, k+":"+text)
	}
	if len(entries) == 0 {
		return nil, nil
	}
	return strings.Join(entries, "|"), nil
}

// vless 输出 Surfboard 的 VLESS:传输 RAW / WebSocket(含 HTTPUpgrade)/ gRPC / XHTTP,
// 安全 无 / TLS / REALITY,flow 只认 xtls-rprx-vision(-udp443),可开 VLESS Encryption。
// 组合限制同 Surge(supportsVlessTransportSecurity)。
func (p *SurfboardProducer) vless(proxy Proxy) (string, error) {
	if !surfboardHasNonBlankValue(proxy, "uuid") {
		return "", fmt.Errorf("VLESS username is missing")
	}
	flow := GetString(proxy, "flow")
	if flow != "" && flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443" {
		return "", fmt.Errorf("Unsupported VLESS flow")
	}
	reality := GetMap(proxy, "reality-opts")
	if reality != nil && GetString(reality, "public-key") == "" {
		return "", fmt.Errorf("VLESS REALITY without public-key")
	}
	if !supportsVlessTransportSecurity(proxy) {
		return "", fmt.Errorf("Unsupported VLESS transport, TLS or flow combination")
	}

	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=vless,%s,%d", GetString(proxy, "name"), GetString(proxy, "server"), GetInt(proxy, "port")))
	add := func(key string, v interface{}) { surfboardAppendValue(result, key, v) }
	add("username", proxy["uuid"])

	switch network := GetString(proxy, "network"); network {
	case "", "tcp", "raw", "none":
	case "ws":
		ws := surgeAnyMap(proxy["ws-opts"])
		add("ws", true)
		if GetBool(ws, "v2ray-http-upgrade") {
			add("ws-http-upgrade", true)
		}
		add("ws-path", ws["path"])
		headers, err := surfboardVlessHeaders(surgeAnyMap(ws["headers"]), false)
		if err != nil {
			return "", err
		}
		add("ws-headers", headers)
	case "grpc":
		grpc := surgeAnyMap(proxy["grpc-opts"])
		add("grpc", true)
		add("grpc-service-name", grpc["grpc-service-name"])
		add("grpc-mode", grpc["_grpc-type"])
		add("grpc-authority", grpc["_grpc-authority"])
	case "xhttp":
		xhttp := surgeAnyMap(proxy["xhttp-opts"])
		if xhttp["download-settings"] != nil {
			return "", fmt.Errorf("VLESS XHTTP download-settings are unsupported")
		}
		add("xhttp", true)
		headers := surgeAnyMap(xhttp["headers"])
		for _, f := range surgeXHTTPFields {
			add("xhttp-"+f.key, xhttpFieldValue(xhttp, headers, f.key, f.path))
		}
		extra, err := surfboardVlessHeaders(headers, true)
		if err != nil {
			return "", err
		}
		add("xhttp-headers", extra)
	default:
		return "", fmt.Errorf("VLESS network %s is unsupported", network)
	}

	if flow != "" {
		add("flow", flow)
	}
	// none 就是不加密,与不写一样(链接里没写 encryption 时解析也会填 none)
	if enc := strings.TrimSpace(GetString(proxy, "encryption")); enc != "" && enc != "none" {
		add("encryption", enc)
	}
	if reality != nil {
		add("reality-public-key", reality["public-key"])
		if sid := GetAnyString(reality, "short-id"); sid != "" {
			add("reality-short-id", sid)
		}
	} else {
		add("tls", proxy["tls"])
		if GetBool(proxy, "tls") {
			add("server-cert-fingerprint-sha256", proxy["tls-fingerprint"])
			add("server-cert-verify-name", proxy["name-cert-verify"])
			add("skip-cert-verify", proxy["skip-cert-verify"])
		}
	}
	if GetBool(proxy, "tls") || reality != nil {
		// 节点关了 SNI 时写 sni=off(上游 b90aab77)
		sni := GetSNI(proxy)
		if GetBool(proxy, "disable-sni") {
			sni = "off"
		}
		if sni != "" {
			add("sni", sni)
		}
		if surfboardHasNonBlankValue(proxy, "alpn") {
			add("alpn", proxy["alpn"])
		}
	}
	add("udp-relay", proxy["udp"])
	add("block-quic", proxy["block-quic"])
	add("underlying-proxy", proxy["underlying-proxy"])

	line := result.String()
	if strings.ContainsAny(line, "\r\n") {
		return "", fmt.Errorf("VLESS proxy contains a line break")
	}
	return line, nil
}

var (
	surfboardHeaderNameRegex     = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	surfboardHeaderBadValueRegex = regexp.MustCompile(`[;\x00-\x08\x0a-\x1f\x7f]`)
)

// h2Connect 输出 Surfboard 的 HTTP/2 CONNECT(上游 bf6e39a0)。用户名 / 密码 / 请求头 / underlying-proxy
// 都加引号并转义;请求头名必须是 HTTP token,值里不能有分号和控制字符(制表符除外)。
func (p *SurfboardProducer) h2Connect(proxy Proxy) (string, error) {
	if surfboardHasNonBlankValue(proxy, "plugin") {
		return "", fmt.Errorf("Surfboard HTTP/2 CONNECT does not support plugins")
	}
	if (proxy["username"] == nil) != (proxy["password"] == nil) {
		return "", fmt.Errorf("HTTP/2 CONNECT authentication requires both username and password")
	}

	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=h2-connect,%s,%d", GetString(proxy, "name"), GetString(proxy, "server"), GetInt(proxy, "port")))
	if v := proxy["username"]; v != nil {
		result.Append(",username=" + quoteProxyValue(fmt.Sprint(v)))
	}
	if v := proxy["password"]; v != nil {
		result.Append(",password=" + quoteProxyValue(fmt.Sprint(v)))
	}

	headers := surgeAnyMap(proxy["headers"])
	var entries []string
	for _, k := range surgeSortedKeys(headers) {
		v := headers[k]
		if v == nil {
			continue
		}
		text := fmt.Sprint(v)
		if !surfboardHeaderNameRegex.MatchString(k) || surfboardHeaderBadValueRegex.MatchString(text) {
			return "", fmt.Errorf("Invalid HTTP/2 CONNECT header name or value")
		}
		entries = append(entries, k+":"+text)
	}
	if len(entries) > 0 {
		result.Append(",headers=" + quoteProxyValue(strings.Join(entries, ";")))
	}

	if v := proxy["max-streams"]; v != nil {
		n, ok := surfboardPositiveInt(v)
		if !ok {
			return "", fmt.Errorf("HTTP/2 CONNECT max-streams must be a positive integer")
		}
		result.Append(fmt.Sprintf(",max-streams=%d", n))
	}
	p.surfboardAppendTlsParams(result, proxy, true)
	result.AppendIfPresent(",udp-relay=%v", "udp")
	switch bq := GetString(proxy, "block-quic"); bq {
	case "auto", "on", "off":
		result.Append(",block-quic=" + bq)
	}
	if v := proxy["underlying-proxy"]; v != nil {
		result.Append(",underlying-proxy=" + quoteProxyValue(fmt.Sprint(v)))
	}

	line := result.String()
	if strings.ContainsAny(line, "\r\n") {
		return "", fmt.Errorf("HTTP/2 CONNECT proxy contains a line break")
	}
	return line, nil
}

// surfboardPositiveInt max-streams 必须是正整数(数字或数字字符串,JS 的 Number.isSafeInteger 口径)。
func surfboardPositiveInt(v interface{}) (int64, bool) {
	f, err := strconv.ParseFloat(strings.TrimSpace(fmt.Sprint(v)), 64)
	if err != nil {
		return 0, false
	}
	if f < 1 || f > 1<<53-1 || f != float64(int64(f)) {
		return 0, false
	}
	return int64(f), true
}
