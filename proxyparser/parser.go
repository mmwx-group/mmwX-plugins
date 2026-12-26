// Package proxyparser 把各类代理节点 URI(vless/vmess/ss/trojan/hysteria2/tuic/naive 等)
// 解析为 clash-meta 风格的 map[string]any。零第三方依赖,供 miaomiaowu / miaomiaowux 共用。
package proxyparser

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// base64DecodeURLSafe decodes URL-safe base64 string
func base64DecodeURLSafe(s string) (string, error) {
	// Replace URL-safe characters
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	// Add padding
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

// parseQueryParams parses URL query string into map
func parseQueryParams(query string) map[string]string {
	params := make(map[string]string)
	if query == "" {
		return params
	}
	pairs := strings.Split(query, "&")
	for _, pair := range pairs {
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) == 2 {
			key, _ := url.QueryUnescape(kv[0])
			// query 是表单编码('+' 是空格),obfs-password 等密码参数也不例外(#885 只动 userinfo)
			value, _ := url.QueryUnescape(kv[1])
			params[key] = value
		} else if len(kv) == 1 {
			key, _ := url.QueryUnescape(kv[0])
			params[key] = ""
		}
	}
	return params
}

// safeDecodeURIComponent safely decodes URI component, returns original on error
func safeDecodeURIComponent(s string) string {
	if s == "" {
		return s
	}
	decoded, err := url.QueryUnescape(s)
	if err != nil {
		return s
	}
	return decoded
}

func toStringMapAny(v any) map[string]any {
	switch m := v.(type) {
	case map[string]any:
		return m
	case map[string]string:
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[k] = val
		}
		return out
	default:
		return nil
	}
}

func firstString(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case []string:
		if len(val) > 0 {
			return val[0]
		}
	case []any:
		for _, item := range val {
			if s, ok := item.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func getTransportHost(node map[string]any) string {
	network, _ := node["network"].(string)
	if network == "" {
		return ""
	}

	optsKeys := []string{network + "-opts"}
	if network == "http" || network == "h2" {
		optsKeys = append(optsKeys, "h2-opts")
	}

	for _, optsKey := range optsKeys {
		opts := toStringMapAny(node[optsKey])
		if opts == nil {
			continue
		}

		headers := toStringMapAny(opts["headers"])
		if headers != nil {
			if host := firstString(headers["Host"]); host != "" {
				return host
			}
			if host := firstString(headers["host"]); host != "" {
				return host
			}
		}

		if host := firstString(opts["host"]); host != "" {
			return host
		}
	}

	return ""
}

func shouldApplyTlsSniFallback(node map[string]any) bool {
	if tls, ok := node["tls"].(bool); ok && tls {
		return true
	}
	t, _ := node["type"].(string)
	switch t {
	case "trojan", "hysteria", "hysteria2", "tuic", "anytls", "miu", "xwan":
		return true
	default:
		return false
	}
}

// THIRD-PARTY BUG FIX
// 允许设置 sni 为空字符串且为防止影响其他逻辑, 这里先改成这样判断
// 本质上是为了防止本来应该使用 server 作为 sni 的情况下, 若之后进行了域名解析, 导致 server 变成 ip 丢失了 sni
// 为了兼容性, 暂时先这么改
// see https://github.com/sub-store-org/Sub-Store/commit/38e49e508b620dac29ae87178cfca80f750468ac
func applyTlsSniFallback(node map[string]any, field string) {
	if !shouldApplyTlsSniFallback(node) {
		return
	}
	if _, exists := node[field]; exists {
		return
	}
	if transportHost := getTransportHost(node); transportHost != "" {
		node[field] = transportHost
		return
	}
	server, _ := node["server"].(string)
	if server != "" && !isIP(server) {
		node[field] = server
	}
}

// parseVmessURL parses vmess:// URL and returns Clash format
func parseVmessURL(uri string) (map[string]any, error) {
	content := strings.TrimPrefix(uri, "vmess://")
	// VLESS 风格的 vmess://uuid@host:port?...(Xray 的分享链接标准,REALITY / finalmask 只能这样写),
	// 按 VLESS 解析后改回 VMess:encryption 是 VMess 的加密方式,alterId 固定 0,不带 flow(上游 5d7126e9)
	if vlessStyleVmess.MatchString(content) {
		node, err := parseVlessURL("vless://" + content)
		if err != nil {
			return nil, err
		}
		node["type"] = "vmess"
		node["cipher"] = normalizeVmessSecurity(getString(node, "encryption", ""))
		node["alterId"] = 0
		delete(node, "encryption")
		delete(node, "flow")
		if name, _ := node["name"].(string); name == "VLESS Node" {
			node["name"] = "VMess Node"
		}
		return node, nil
	}
	jsonStr, err := base64DecodeURLSafe(content)
	if err != nil {
		return nil, fmt.Errorf("decode vmess: %w", err)
	}

	var config map[string]any
	if err := json.Unmarshal([]byte(jsonStr), &config); err != nil {
		return nil, fmt.Errorf("parse vmess json: %w", err)
	}

	name := getString(config, "ps", getString(config, "name", "VMess Node"))
	server := getString(config, "add", getString(config, "address", ""))
	port := getInt(config, "port", 0)
	uuid := getString(config, "id", "")
	alterId := getInt(config, "aid", 0)
	cipher := getString(config, "scy", "auto")
	network := getString(config, "net", "tcp")
	tls := getString(config, "tls", "")

	udp := true
	if v, ok := config["udp"]; ok {
		switch val := v.(type) {
		case bool:
			udp = val
		case string:
			udp = val != "false" && val != "0"
		}
	}

	node := map[string]any{
		"name":    name,
		"type":    "vmess",
		"server":  server,
		"port":    port,
		"uuid":    uuid,
		"alterId": alterId,
		"cipher":  cipher,
		"network": network,
		"udp":     udp,
		"tfo":     false,
	}

	// TLS
	node["tls"] = tls == "tls"

	// SNI/Servername
	if _, ok := config["sni"]; ok {
		node["servername"] = safeDecodeURIComponent(getString(config, "sni", ""))
	} else if host := getString(config, "host", ""); host != "" && tls == "tls" {
		node["servername"] = safeDecodeURIComponent(host)
	}

	// ALPN
	if alpn := getString(config, "alpn", ""); alpn != "" {
		node["alpn"] = strings.Split(alpn, ",")
	}

	// Client Fingerprint(client-fingerprint 是别名,上游 eb8c97a2)
	if fp := getString(config, "fp", getString(config, "client-fingerprint", "")); fp != "" {
		node["client-fingerprint"] = fp
	}
	for _, key := range certFingerprintAliases {
		if fp := getString(config, key, ""); fp != "" {
			node["tls-fingerprint"] = fp
			break
		}
	}

	// Skip cert verify
	if allowInsecure := config["allowInsecure"]; allowInsecure != nil {
		switch v := allowInsecure.(type) {
		case bool:
			node["skip-cert-verify"] = v
		case string:
			node["skip-cert-verify"] = v == "1"
		case float64:
			node["skip-cert-verify"] = v == 1
		}
	}

	// WebSocket
	if network == "ws" {
		wsOpts := map[string]any{
			"path": safeDecodeURIComponent(getString(config, "path", "/")),
		}
		if host := getString(config, "host", ""); host != "" {
			wsOpts["headers"] = map[string]string{"Host": safeDecodeURIComponent(host)}
		} else {
			wsOpts["headers"] = map[string]string{}
		}
		node["ws-opts"] = wsOpts
	}

	// HTTPUpgrade → ws + v2ray-http-upgrade(见 httpUpgradeWSOpts)
	if network == "httpupgrade" {
		node["network"] = "ws"
		node["ws-opts"] = httpUpgradeWSOpts(
			safeDecodeURIComponent(getString(config, "path", "/")),
			safeDecodeURIComponent(getString(config, "host", "")),
			getString(config, "ed", ""))
	}

	// HTTP/2:host 可以逗号分隔写多个(V2RayN 的写法),拆成列表(上游 9404971f)
	if network == "h2" {
		h2Opts := map[string]any{
			"path": safeDecodeURIComponent(getString(config, "path", "/")),
		}
		h2Opts["host"] = splitHostList(safeDecodeURIComponent(getString(config, "host", "")))
		node["h2-opts"] = h2Opts
	}

	// gRPC
	if network == "grpc" {
		node["grpc-opts"] = map[string]any{
			"grpc-service-name": safeDecodeURIComponent(getString(config, "path", getString(config, "grpc-service-name", ""))),
		}
	}

	applyTlsSniFallback(node, "servername")

	return node, nil
}

// parseShadowsocksURL parses ss:// URL and returns Clash format
func parseShadowsocksURL(uri string) (map[string]any, error) {
	content := strings.TrimPrefix(uri, "ss://")
	name := "SS Node"
	mainPart := content

	// Extract name
	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
	}

	// Extract query params
	var queryParams map[string]string
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		queryParams = parseQueryParams(mainPart[idx+1:])
		mainPart = mainPart[:idx]
	}

	mainPart = strings.TrimSuffix(mainPart, "/")

	var server, method, password string
	var port int

	if strings.Contains(mainPart, "@") {
		atIdx := strings.LastIndex(mainPart, "@")
		// userinfo 不是表单编码,'+' 是字面量。2022 的 PSK 和标准 base64 userinfo 都含 '+',
		// 只要同时出现 %3D / %2F / %3A,QueryUnescape 就把 '+' 变成空格(#885)。
		authPart := unescapeKeepPlus(mainPart[:atIdx])
		serverPart := mainPart[atIdx+1:]

		// Parse server:port
		lastColon := strings.LastIndex(serverPart, ":")
		if lastColon == -1 {
			return nil, fmt.Errorf("invalid ss url: missing port")
		}
		server = serverPart[:lastColon]
		port, _ = strconv.Atoi(serverPart[lastColon+1:])

		// Known ciphers for plaintext format detection
		knownCiphers := []string{
			"aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
			"aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
			"aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
			"chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
			"chacha20-ietf", "chacha20", "xchacha20",
			"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
			"2022-blake3-chacha20-poly1305",
			"rc4-md5", "none",
		}

		var matchedCipher string
		for _, cipher := range knownCiphers {
			if strings.HasPrefix(authPart, cipher+":") {
				matchedCipher = cipher
				break
			}
		}

		if matchedCipher != "" {
			method = matchedCipher
			password = authPart[len(matchedCipher)+1:]
		} else {
			// base64 encoded format
			decoded, err := base64DecodeURLSafe(authPart)
			if err != nil {
				return nil, fmt.Errorf("decode ss auth: %w", err)
			}
			colonIdx := strings.Index(decoded, ":")
			if colonIdx == -1 {
				return nil, fmt.Errorf("invalid ss auth format")
			}
			method = decoded[:colonIdx]
			password = decoded[colonIdx+1:]
		}
	} else {
		// Fully encoded format
		decoded, err := base64DecodeURLSafe(mainPart)
		if err != nil {
			return nil, fmt.Errorf("decode ss: %w", err)
		}
		atIdx := strings.LastIndex(decoded, "@")
		if atIdx == -1 {
			return nil, fmt.Errorf("invalid ss format")
		}
		authPart := decoded[:atIdx]
		serverPart := decoded[atIdx+1:]

		colonIdx := strings.Index(authPart, ":")
		if colonIdx == -1 {
			return nil, fmt.Errorf("invalid ss auth")
		}
		method = authPart[:colonIdx]
		password = authPart[colonIdx+1:]

		lastColon := strings.LastIndex(serverPart, ":")
		if lastColon == -1 {
			return nil, fmt.Errorf("invalid ss server")
		}
		server = serverPart[:lastColon]
		port, _ = strconv.Atoi(serverPart[lastColon+1:])
	}

	node := map[string]any{
		"name":     name,
		"type":     "ss",
		"server":   server,
		"port":     port,
		"cipher":   method,
		"password": password,
		"udp":      true,
	}
	// udp=0 / false / off 视为关闭,其余(含不写)都开 —— 与上游 Sub-Store 7b9d8227 一致
	if queryParams != nil {
		if v, ok := queryParams["udp"]; ok && isFalseFlag(v) {
			node["udp"] = false
		}
	}

	// Plugin
	if queryParams != nil {
		if plugin := queryParams["plugin"]; plugin != "" {
			pluginInfo := parseSSPlugin(plugin)
			if pluginInfo != nil {
				node["plugin"] = pluginInfo["plugin"]
				if opts, ok := pluginInfo["plugin-opts"]; ok {
					node["plugin-opts"] = opts
				}
				if fp, ok := pluginInfo["client-fingerprint"]; ok {
					node["client-fingerprint"] = fp
				}
			}
		}
		applySSTransport(node, queryParams)
	}

	return node, nil
}

// applySSTransport 读 SS 链接里 Xray 写法的传输层与 TLS / REALITY 参数(type / security / sni / fp / alpn /
// pbk / sid / spx / mode / extra),写法对齐上游 Sub-Store 的 URI_SS 与本包 URI 产出器的 encodeShadowsocks。
// 原来一个都不读,产出器写出去的这些参数导回来全丢。只写链接里出现了的字段。
//
// extra 只在 XHTTP 传输或 REALITY 时有意义,原样存进 _extra(上游 d8fc0e69);
// 与上游不同,REALITY 不要求同时写了 type(本包产出器在 TCP 传输时不写 type)。
func applySSTransport(node map[string]any, params map[string]string) {
	security := params["security"]
	if security != "" && security != "none" {
		node["tls"] = true
	}
	if scv, _ := skipCertVerify(params); scv {
		node["skip-cert-verify"] = true
	}
	if sni := firstNonEmpty(params, "sni", "peer"); sni != "" {
		node["sni"] = sni
	}
	if fp := params["fp"]; fp != "" {
		if _, exists := node["client-fingerprint"]; !exists {
			node["client-fingerprint"] = fp
		}
	}
	if alpn := params["alpn"]; alpn != "" {
		node["alpn"] = strings.Split(alpn, ",")
	}

	network := params["type"]
	switch network {
	case "":
	case "httpupgrade":
		node["network"] = "ws"
		node["ws-opts"] = httpUpgradeWSOpts(params["path"], params["host"], params["ed"])
	case "grpc":
		node["network"] = network
		grpcOpts := map[string]any{}
		if v := params["serviceName"]; v != "" {
			grpcOpts["grpc-service-name"] = v
		}
		if v := params["mode"]; v != "" {
			grpcOpts["_grpc-type"] = v
		}
		if v := params["authority"]; v != "" {
			grpcOpts["_grpc-authority"] = v
		}
		node["grpc-opts"] = grpcOpts
	default:
		node["network"] = network
		opts := map[string]any{}
		if path := params["path"]; path != "" {
			opts["path"] = path
		}
		if host := params["host"]; host != "" {
			opts["headers"] = map[string]string{"Host": host}
		}
		if len(opts) > 0 {
			node[network+"-opts"] = opts
		}
	}

	if security == "reality" {
		realityOpts := map[string]any{}
		if v := params["pbk"]; v != "" {
			realityOpts["public-key"] = v
		}
		if v := params["sid"]; v != "" {
			realityOpts["short-id"] = v
		}
		if v := params["spx"]; v != "" {
			realityOpts["spider-x"] = v
		}
		node["reality-opts"] = realityOpts
		if v := params["mode"]; v != "" && network != "grpc" {
			node["_mode"] = v
		}
	}
	if extra := params["extra"]; extra != "" && (network == "xhttp" || security == "reality") {
		node["_extra"] = extra
	}
}

// parseSSPlugin parses SS plugin string
func parseSSPlugin(pluginStr string) map[string]any {
	// pluginStr 已被 parseQueryParams 按表单解过一层,这里再解一层是兼容双重编码;
	// 这一层不能再把 '+' 当空格,否则 shadow-tls 密码 / obfs-host 里的 '+' 导不回来。
	decoded := unescapeKeepPlus(pluginStr)
	parts := strings.Split(decoded, ";")
	if len(parts) == 0 {
		return nil
	}

	pluginName := strings.TrimSpace(parts[0])
	if pluginName == "" {
		return nil
	}

	plugin := pluginName
	if pluginName == "obfs-local" || pluginName == "simple-obfs" {
		plugin = "obfs"
	}

	opts := make(map[string]any)
	var clientFingerprint string

	for i := 1; i < len(parts); i++ {
		part := strings.TrimSpace(parts[i])
		if part == "" {
			continue
		}
		eqIdx := strings.Index(part, "=")
		if eqIdx == -1 {
			continue
		}
		key := part[:eqIdx]
		value := part[eqIdx+1:]

		switch plugin {
		case "obfs":
			if key == "obfs" {
				opts["mode"] = value
			} else if key == "obfs-host" || key == "host" {
				opts["host"] = value
			}
		case "v2ray-plugin", "gost-plugin":
			switch key {
			case "mode":
				opts["mode"] = value
			case "tls":
				opts["tls"] = value == "true" || value == "1"
			case "host":
				opts["host"] = value
			case "path":
				opts["path"] = value
			case "mux":
				opts["mux"] = value == "true" || value == "1"
			case "fingerprint":
				opts["fingerprint"] = value
			case "skip-cert-verify":
				opts["skip-cert-verify"] = value == "true" || value == "1"
			case "v2ray-http-upgrade":
				opts["v2ray-http-upgrade"] = value == "true" || value == "1"
			}
		case "shadow-tls":
			switch key {
			case "host":
				opts["host"] = value
			case "password":
				opts["password"] = value
			case "version":
				opts["version"], _ = strconv.Atoi(value)
			case "fp", "client-fingerprint":
				clientFingerprint = value
			}
		case "restls":
			switch key {
			case "host":
				opts["host"] = value
			case "password":
				opts["password"] = value
			case "version-hint":
				opts["version-hint"] = value
			case "restls-script":
				opts["restls-script"] = value
			case "fp", "client-fingerprint":
				clientFingerprint = value
			}
		default:
			opts[key] = value
		}
	}

	result := map[string]any{"plugin": plugin}
	if len(opts) > 0 {
		result["plugin-opts"] = opts
	}
	if clientFingerprint != "" {
		result["client-fingerprint"] = clientFingerprint
	}
	return result
}

// parseShadowsocksRURL parses ssr:// URL
func parseShadowsocksRURL(uri string) (map[string]any, error) {
	content := strings.TrimPrefix(uri, "ssr://")
	decoded, err := base64DecodeURLSafe(content)
	if err != nil {
		return nil, fmt.Errorf("decode ssr: %w", err)
	}

	// Split main part and params
	parts := strings.SplitN(decoded, "/?", 2)
	mainPart := parts[0]
	paramsPart := ""
	if len(parts) > 1 {
		paramsPart = parts[1]
	}

	// Parse main part: server:port:protocol:method:obfs:base64(password)
	segments := strings.Split(mainPart, ":")
	if len(segments) < 6 {
		return nil, fmt.Errorf("invalid ssr format")
	}

	passwordBase64 := segments[len(segments)-1]
	obfs := segments[len(segments)-2]
	method := segments[len(segments)-3]
	protocol := segments[len(segments)-4]
	portStr := segments[len(segments)-5]
	server := strings.Join(segments[:len(segments)-5], ":")

	port, _ := strconv.Atoi(portStr)
	password, _ := base64DecodeURLSafe(passwordBase64)

	// Parse params
	params := parseQueryParams(paramsPart)
	name := "SSR Node"
	if remarks := params["remarks"]; remarks != "" {
		name, _ = base64DecodeURLSafe(remarks)
	}
	obfsParam := ""
	if op := params["obfsparam"]; op != "" {
		obfsParam, _ = base64DecodeURLSafe(op)
	}
	protoParam := ""
	if pp := params["protoparam"]; pp != "" {
		protoParam, _ = base64DecodeURLSafe(pp)
	}

	node := map[string]any{
		"name":     name,
		"type":     "ssr",
		"server":   server,
		"port":     port,
		"cipher":   method,
		"password": password,
		"protocol": protocol,
		"obfs":     obfs,
		"udp":      true,
	}

	if obfsParam != "" {
		node["obfs-param"] = obfsParam
	}
	if protoParam != "" {
		node["protocol-param"] = protoParam
	}

	return node, nil
}

// parseSocksURL parses socks:// or socks5:// URL
func parseSocksURL(uri string) (map[string]any, error) {
	var content string
	isPlainAuth := false

	if strings.HasPrefix(uri, "socks5://") {
		content = strings.TrimPrefix(uri, "socks5://")
		isPlainAuth = true
	} else {
		content = strings.TrimPrefix(uri, "socks://")
	}

	mainPart := content
	name := ""

	// Extract name
	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
	}

	// Remove query params
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		mainPart = mainPart[:idx]
	}

	var server, username, password string
	var port int

	atIdx := strings.LastIndex(mainPart, "@")
	if atIdx == -1 {
		// No auth
		parts := strings.Split(mainPart, ":")
		server = parts[0]
		if len(parts) > 1 {
			port, _ = strconv.Atoi(parts[1])
		}
	} else {
		authPart := mainPart[:atIdx]
		serverPart := mainPart[atIdx+1:]

		if isPlainAuth {
			colonIdx := strings.Index(authPart, ":")
			if colonIdx != -1 {
				username = unescapeKeepPlus(authPart[:colonIdx])
				password = unescapeKeepPlus(authPart[colonIdx+1:])
			} else {
				username = unescapeKeepPlus(authPart)
			}
		} else {
			// 导出端(uri.go)对 base64 做了 PathEscape,'/' 会写成 %2F,先解 %XX 再解 base64
			decoded, err := base64DecodeURLSafe(unescapeKeepPlus(authPart))
			if err == nil {
				colonIdx := strings.Index(decoded, ":")
				if colonIdx != -1 {
					username = decoded[:colonIdx]
					password = decoded[colonIdx+1:]
				} else {
					username = decoded
				}
			}
		}

		// Parse server:port (support IPv6)
		if strings.HasPrefix(serverPart, "[") {
			closeBracket := strings.Index(serverPart, "]")
			if closeBracket != -1 {
				server = serverPart[1:closeBracket]
				portPart := serverPart[closeBracket+1:]
				port, _ = strconv.Atoi(strings.TrimPrefix(portPart, ":"))
			}
		} else {
			lastColon := strings.LastIndex(serverPart, ":")
			if lastColon != -1 {
				server = serverPart[:lastColon]
				port, _ = strconv.Atoi(serverPart[lastColon+1:])
			} else {
				server = serverPart
			}
		}
	}

	if name == "" {
		name = fmt.Sprintf("%s:%d", server, port)
	}

	node := map[string]any{
		"name":   name,
		"type":   "socks5",
		"server": server,
		"port":   port,
		"udp":    true,
	}
	if username != "" {
		node["username"] = username
	}
	if password != "" {
		node["password"] = password
	}

	return node, nil
}

// parseTrojanURL parses trojan:// URL
func parseTrojanURL(uri string) (map[string]any, error) {
	content := strings.TrimPrefix(uri, "trojan://")
	name := "Trojan Node"
	mainPart := content

	// Extract name
	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
	}

	// Extract query params
	var queryParams map[string]string
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		queryParams = parseQueryParams(mainPart[idx+1:])
		mainPart = mainPart[:idx]
	}
	mainPart = strings.TrimSuffix(mainPart, "/")

	// Parse password@server:port
	atIdx := strings.LastIndex(mainPart, "@")
	if atIdx == -1 {
		return nil, fmt.Errorf("invalid trojan url: missing @")
	}

	password := unescapeKeepPlus(mainPart[:atIdx])
	serverPart := mainPart[atIdx+1:]

	server, port := parseServerPortWithDefault(serverPart, 443)

	node := map[string]any{
		"name":     name,
		"type":     "trojan",
		"server":   server,
		"port":     port,
		"password": password,
		"udp":      true,
		"tls":      true, // Trojan 默认启用 TLS
	}

	// SNI (支持显式空字符串)
	if sni, ok := queryParams["sni"]; ok {
		node["sni"] = safeDecodeURIComponent(sni)
	} else if peer, ok := queryParams["peer"]; ok {
		node["sni"] = safeDecodeURIComponent(peer)
	} else if host, ok := queryParams["host"]; ok {
		node["sni"] = safeDecodeURIComponent(host)
	}

	// Network
	network := queryParams["type"]
	if network == "" {
		network = "tcp"
	}
	node["network"] = network

	// Transport options
	if network == "ws" {
		wsOpts := map[string]any{
			"path": safeDecodeURIComponent(queryParams["path"]),
		}
		if wsOpts["path"] == "" {
			wsOpts["path"] = "/"
		}
		if host := queryParams["host"]; host != "" {
			wsOpts["headers"] = map[string]string{"Host": safeDecodeURIComponent(host)}
		} else {
			wsOpts["headers"] = map[string]string{}
		}
		applyWSEarlyData(wsOpts, queryParams)
		node["ws-opts"] = wsOpts
	} else if network == "httpupgrade" {
		// HTTPUpgrade → ws + v2ray-http-upgrade(见 httpUpgradeWSOpts)
		node["network"] = "ws"
		node["ws-opts"] = httpUpgradeWSOpts(queryParams["path"], queryParams["host"], queryParams["ed"])
	} else if network == "grpc" {
		node["grpc-opts"] = map[string]any{
			"grpc-service-name": safeDecodeURIComponent(queryParams["serviceName"]),
		}
	} else if network == "h2" || network == "http" {
		h2Opts := map[string]any{
			"path": safeDecodeURIComponent(queryParams["path"]),
		}
		if h2Opts["path"] == "" {
			h2Opts["path"] = "/"
		}
		if host := queryParams["host"]; host != "" {
			h2Opts["host"] = []string{safeDecodeURIComponent(host)}
		} else {
			h2Opts["host"] = []string{}
		}
		node["h2-opts"] = h2Opts
	}
	applyTlsSniFallback(node, "sni")

	// ALPN
	if alpn := queryParams["alpn"]; alpn != "" {
		node["alpn"] = strings.Split(alpn, ",")
	}

	// Fingerprint(client-fingerprint 是别名,上游 eb8c97a2)
	if fp := firstNonEmpty(queryParams, "fp", "client-fingerprint"); fp != "" {
		node["client-fingerprint"] = fp
	}

	// Skip cert verify
	scv, _ := skipCertVerify(queryParams)
	node["skip-cert-verify"] = scv
	if pin := certFingerprint(queryParams); pin != "" {
		node["tls-fingerprint"] = pin
	}

	return node, nil
}

// parseVlessURL parses vless:// URL
func parseVlessURL(uri string) (map[string]any, error) {
	content := strings.TrimPrefix(uri, "vless://")
	name := ""
	hasName := false
	mainPart := content

	// Extract name
	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
		hasName = true
	}

	// Extract query params
	var queryParams map[string]string
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		queryParams = parseQueryParams(mainPart[idx+1:])
		mainPart = mainPart[:idx]
	}
	mainPart = strings.TrimSuffix(mainPart, "/")

	// Parse uuid@server:port
	atIdx := strings.LastIndex(mainPart, "@")
	// Shadowrocket 的非标写法:地址整段 base64(「加密方式:uuid@服务器:端口」),参数照常跟在 ? 后面
	hasBase64Address := false
	if atIdx == -1 {
		decoded, err := base64DecodeURLSafe(unescapeKeepPlus(mainPart))
		if err != nil || !strings.Contains(decoded, "@") {
			return nil, fmt.Errorf("invalid vless url: missing @")
		}
		hasBase64Address = true
		mainPart = strings.TrimSuffix(decoded, "/")
		atIdx = strings.LastIndex(mainPart, "@")
	}

	uuid := mainPart[:atIdx]
	if hasBase64Address {
		// 去掉前面的加密方式(none:)
		if _, after, ok := strings.Cut(uuid, ":"); ok {
			uuid = after
		}
	}
	serverPart := mainPart[atIdx+1:]

	server, port := parseServerPortWithDefault(serverPart, 443)

	// 没有 #名字 时用 remarks / remark(Shadowrocket)
	if !hasName {
		name = firstNonEmpty(queryParams, "remarks", "remark")
		if name == "" {
			name = "VLESS Node"
		}
	}

	security := queryParams["security"]
	_, hasSecurity := queryParams["security"]
	if security == "" {
		security = "none"
	}
	// 带了公钥就是 REALITY(Shadowrocket 的链接常常不写 security)
	isReality := security == "reality" || firstNonEmpty(queryParams, "pbk", "public-key") != ""
	tlsEnabled := security == "tls" || isReality
	// Shadowrocket 的老写法 tls=1:base64 地址,或没写 security 时才认(上游 1028246d)
	if legacyTLSFlag(queryParams["tls"]) && (hasBase64Address || !hasSecurity) {
		tlsEnabled = true
	}

	encryption := queryParams["encryption"]
	if encryption == "" {
		encryption = "none"
	}

	// flow 没写时认 Shadowrocket 的 xtls=1 / 2
	flow := queryParams["flow"]
	if flow == "" {
		switch queryParams["xtls"] {
		case "1":
			flow = "xtls-rprx-direct"
		case "2":
			flow = "xtls-rprx-vision"
		}
	}

	node := map[string]any{
		"name":       name,
		"type":       "vless",
		"server":     server,
		"port":       port,
		"uuid":       uuid,
		"udp":        true,
		"tls":        tlsEnabled,
		"flow":       flow,
		"encryption": encryption,
	}

	// Network
	network := queryParams["type"]
	// Shadowrocket 的老写法:不写 type,传输写在 obfs 里(websocket / grpc / none …)
	if network == "" {
		if obfs := queryParams["obfs"]; obfs != "" && obfs != "none" {
			network = obfs
		}
	}
	switch network {
	case "":
		network = "tcp"
	case "websocket":
		network = "ws"
	case "splithttp":
		// SplitHTTP 是 XHTTP 的旧名(上游 a032bc1e)
		network = "xhttp"
	}
	httpUpgrade := network == "httpupgrade"
	if httpUpgrade {
		// mihomo 没有 httpupgrade 这种 network,写成 ws + v2ray-http-upgrade
		network = "ws"
	}
	node["network"] = network

	// SNI/Servername (支持显式空字符串);Shadowrocket 写 peer
	if sni, ok := queryParams["sni"]; ok {
		node["servername"] = safeDecodeURIComponent(sni)
	} else if peer := queryParams["peer"]; peer != "" {
		node["servername"] = safeDecodeURIComponent(peer)
	}

	// 客户端指纹:TLS 与 REALITY 都读;client-fingerprint / fingerprint 是别名(上游 eb8c97a2 / 1028246d)
	if fp := firstNonEmpty(queryParams, "fp", "client-fingerprint", "fingerprint"); fp != "" {
		node["client-fingerprint"] = fp
	}

	// Skip cert verify（统一别名）
	scv, _ := skipCertVerify(queryParams)
	node["skip-cert-verify"] = scv
	if pin := certFingerprint(queryParams); pin != "" {
		node["tls-fingerprint"] = pin
	}

	// 传输层 Host:host= 优先;Shadowrocket 写 obfsParam,可能是 JSON 写的整组请求头
	host, extraHeaders := vlessTransportHost(queryParams)

	// Reality
	if isReality {
		node["skip-cert-verify"] = true
		realityOpts := map[string]any{}
		if pbk := firstNonEmpty(queryParams, "pbk", "public-key"); pbk != "" {
			realityOpts["public-key"] = pbk
			// 上游 5d7126e9:support-x25519mlkem768 的真值写法与 Go 的 strconv.ParseBool 一致
			switch queryParams["support-x25519mlkem768"] {
			case "1", "t", "T", "true", "TRUE", "True":
				realityOpts["support-x25519mlkem768"] = true
			}
		}
		if sid := queryParams["sid"]; sid != "" {
			realityOpts["short-id"] = sid
		} else {
			realityOpts["short-id"] = ""
		}
		if spx := firstNonEmpty(queryParams, "spx", "spider-x"); spx != "" {
			realityOpts["spider-x"] = spx
		}
		node["reality-opts"] = realityOpts
	}

	// Transport options
	if httpUpgrade {
		wsOpts := httpUpgradeWSOpts(queryParams["path"], host, queryParams["ed"])
		if eh := queryParams["eh"]; eh != "" {
			wsOpts["early-data-header-name"] = eh
		}
		mergeHeaders(wsOpts, extraHeaders)
		node["ws-opts"] = wsOpts
	} else if network == "ws" {
		wsOpts := map[string]any{
			"path": safeDecodeURIComponent(queryParams["path"]),
		}
		if wsOpts["path"] == "" {
			wsOpts["path"] = "/"
		}
		if host != "" {
			wsOpts["headers"] = map[string]string{"Host": safeDecodeURIComponent(host)}
		} else {
			wsOpts["headers"] = map[string]string{}
		}
		mergeHeaders(wsOpts, extraHeaders)
		applyWSEarlyData(wsOpts, queryParams)
		node["ws-opts"] = wsOpts
	} else if network == "grpc" {
		serviceName := queryParams["serviceName"]
		if serviceName == "" {
			serviceName = queryParams["path"]
		}
		grpcOpts := map[string]any{
			"grpc-service-name": safeDecodeURIComponent(serviceName),
		}
		// mode=gun|multi(Xray 的 multiMode)与 authority:Surge / Egern 等要用,
		// 记成内部字段 _grpc-type / _grpc-authority(与 Sub-Store 同名),clash 系 producer 输出前会删掉
		if mode := strings.TrimSpace(queryParams["mode"]); mode != "" {
			grpcOpts["_grpc-type"] = mode
		}
		if authority := strings.TrimSpace(safeDecodeURIComponent(queryParams["authority"])); authority != "" {
			grpcOpts["_grpc-authority"] = authority
		}
		node["grpc-opts"] = grpcOpts
	} else if network == "h2" || network == "http" {
		h2Opts := map[string]any{
			"path": safeDecodeURIComponent(queryParams["path"]),
		}
		if h2Opts["path"] == "" {
			h2Opts["path"] = "/"
		}
		// h2 的 host 可以逗号分隔写多个(与 V2RayN VMess 一致)
		h2Opts["host"] = splitHostList(safeDecodeURIComponent(host))
		node["h2-opts"] = h2Opts
	} else if network == "xhttp" {
		node["network"] = "xhttp"
		xhttpOpts := map[string]any{
			"path": safeDecodeURIComponent(queryParams["path"]),
		}
		if xhttpOpts["path"] == "" {
			xhttpOpts["path"] = "/"
		}
		if host != "" {
			// mihomo 的 xhttp 只认 xhttp-opts.host(headers 里的 Host 不生效);headers.Host 留给旧的读法
			xhttpOpts["host"] = safeDecodeURIComponent(host)
			xhttpOpts["headers"] = map[string]string{"Host": safeDecodeURIComponent(host)}
		} else {
			xhttpOpts["headers"] = map[string]string{}
		}
		mergeHeaders(xhttpOpts, extraHeaders)
		if mode := queryParams["mode"]; mode != "" {
			node["mode"] = mode
			xhttpOpts["mode"] = mode // mihomo 只读 xhttp-opts.mode
		} else {
			node["mode"] = "auto"
		}
		// Xray 的进阶选项(填充、请求头、连接复用、上下行分离…)
		applyXHTTPExtra(xhttpOpts, queryParams["extra"])
		node["xhttp-opts"] = xhttpOpts
	}
	applyTlsSniFallback(node, "servername")
	if _, exists := node["servername"]; !exists {
		if tlsEnabled, ok := node["tls"].(bool); !ok || !tlsEnabled {
			node["servername"] = server
		}
	}

	// ALPN
	if alpn := queryParams["alpn"]; alpn != "" {
		node["alpn"] = strings.Split(alpn, ",")
	}

	// headerType
	if headerType := queryParams["headerType"]; headerType != "" {
		node["headerType"] = headerType
	}

	setFinalmask(node, queryParams["fm"])

	return node, nil
}

// legacyTLSFlag Shadowrocket 的 tls= 参数,写法与上游的 /TRUE|1/i 一致。
func legacyTLSFlag(v string) bool {
	return strings.Contains(strings.ToUpper(v), "TRUE") || strings.Contains(v, "1")
}

// vlessTransportHost 取传输层的 Host:host= 优先(写了空值也算写了);没有就看 Shadowrocket 的 obfsParam ——
// 可能就是 Host,也可能是 JSON 写的整组请求头({"Host":"…","User-Agent":"…"}),Host 以外的请求头另外返回。
func vlessTransportHost(params map[string]string) (string, map[string]string) {
	if host, ok := params["host"]; ok {
		return host, nil
	}
	obfsParam := params["obfsParam"]
	if obfsParam == "" {
		return "", nil
	}
	var headers map[string]any
	if err := json.Unmarshal([]byte(obfsParam), &headers); err != nil || headers == nil {
		return obfsParam, nil
	}
	host := ""
	extra := map[string]string{}
	for k, v := range headers {
		s, ok := v.(string)
		if !ok {
			continue
		}
		if strings.EqualFold(k, "host") {
			if host == "" || k == "Host" {
				host = s
			}
			continue
		}
		extra[k] = s
	}
	return host, extra
}

// mergeHeaders 把额外的请求头并进 opts.headers(已有的不覆盖)。
func mergeHeaders(opts map[string]any, extra map[string]string) {
	if len(extra) == 0 {
		return
	}
	headers, _ := opts["headers"].(map[string]string)
	if headers == nil {
		headers = map[string]string{}
	}
	for k, v := range extra {
		if _, exists := headers[k]; !exists {
			headers[k] = v
		}
	}
	opts["headers"] = headers
}

// setFinalmask 存 Xray finalmask(URI 的 fm=):JSON 对象就存对象,解析不了或不是对象就原样存字符串(上游 18dfe4c0)。
// 存成下划线开头的 _finalmask:Clash/mihomo 不认识 finalmask,clash 系 producer 会丢掉 _ 开头的字段,
// URI producer 再原样写回 fm=。
func setFinalmask(node map[string]any, fm string) {
	if fm == "" {
		return
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(fm), &obj); err == nil && obj != nil {
		node["_finalmask"] = obj
	} else {
		node["_finalmask"] = fm
	}
}

// vlessStyleVmess vmess:// 后面直接是 用户@主机 的写法(而不是 base64 JSON)
var vlessStyleVmess = regexp.MustCompile(`^[^/?#]+@`)

// normalizeVmessSecurity 对应上游 normalizeVmessSecurity(通用取值):
// 去空白转小写,chacha20-ietf-poly1305 归一成 chacha20-poly1305,认不出的回落 auto
func normalizeVmessSecurity(security string) string {
	v := strings.ToLower(strings.TrimSpace(security))
	if v == "chacha20-ietf-poly1305" {
		v = "chacha20-poly1305"
	}
	switch v {
	case "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305":
		return v
	}
	return "auto"
}

// parseHysteriaURL parses hysteria:// URL
func parseHysteriaURL(uri string) (map[string]any, error) {
	return parseHysteriaGeneric(uri, "hysteria")
}

// parseHysteria2URL parses hysteria2:// or hy2:// URL
func parseHysteria2URL(uri string) (map[string]any, error) {
	uri = strings.Replace(uri, "hy2://", "hysteria2://", 1)
	return parseHysteriaGeneric(uri, "hysteria2")
}

// parseXwanURL parses xwan:// URL —— 妙妙屋自有协议(MeowX / meowC 客户端与 fork 的 xray、mihomo 支持),写法与 hysteria2:// 相同。
func parseXwanURL(uri string) (map[string]any, error) { return parseHysteriaGeneric(uri, "xwan") }

// parseHysteriaGeneric parses hysteria, hysteria2 or xwan URL
func parseHysteriaGeneric(uri string, protocol string) (map[string]any, error) {
	content := strings.TrimPrefix(uri, protocol+"://")
	name := protocol + " Node"
	mainPart := content

	// Extract name
	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
	}

	// Extract query params
	var queryParams map[string]string
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		queryParams = parseQueryParams(mainPart[idx+1:])
		mainPart = mainPart[:idx]
	}
	mainPart = strings.TrimSuffix(mainPart, "/")

	// Parse password@server:port
	atIdx := strings.LastIndex(mainPart, "@")
	if atIdx == -1 {
		return nil, fmt.Errorf("invalid %s url: missing @", protocol)
	}

	password := unescapeKeepPlus(mainPart[:atIdx])
	serverPart := mainPart[atIdx+1:]

	server, port, hopPorts := parseServerPortHop(serverPart)

	node := map[string]any{
		"name":     name,
		"type":     protocol,
		"server":   server,
		"port":     port,
		"password": password,
		"udp":      true,
	}

	// SNI (支持显式空字符串)
	if sni, ok := queryParams["sni"]; ok {
		node["sni"] = safeDecodeURIComponent(sni)
	} else if peer, ok := queryParams["peer"]; ok {
		node["sni"] = safeDecodeURIComponent(peer)
	}

	// OBFS
	if obfs := queryParams["obfs"]; obfs != "" {
		node["obfs"] = obfs
		if obfsPassword := queryParams["obfs-password"]; obfsPassword != "" {
			node["obfs-password"] = obfsPassword
		} else if obfsParam := queryParams["obfsParam"]; obfsParam != "" {
			node["obfs-password"] = obfsParam
		}
	}

	// ALPN
	if alpn := queryParams["alpn"]; alpn != "" {
		node["alpn"] = strings.Split(alpn, ",")
	}

	// Skip cert verify
	scv, _ := skipCertVerify(queryParams)
	node["skip-cert-verify"] = scv

	// Client fingerprint
	if fp := queryParams["fp"]; fp != "" {
		node["client-fingerprint"] = fp
	}

	// Bandwidth
	if up := queryParams["up"]; up != "" {
		node["up"] = up
	} else if upmbps := queryParams["upmbps"]; upmbps != "" {
		node["up"] = upmbps
	}
	if down := queryParams["down"]; down != "" {
		node["down"] = down
	} else if downmbps := queryParams["downmbps"]; downmbps != "" {
		node["down"] = downmbps
	}

	// Port hopping：authority 中的端口范围/列表（如 443,20000-30000），query 的 mport / ports 优先
	if hopPorts != "" {
		node["ports"] = hopPorts
	}
	if ports := firstNonEmpty(queryParams, "mport", "ports"); ports != "" {
		node["ports"] = ports
	}
	// 端口跳跃间隔
	if hi := firstNonEmpty(queryParams, "hop-interval", "hopInterval"); hi != "" {
		if n, err := strconv.Atoi(hi); err == nil {
			node["hop-interval"] = n
		}
	}
	// 证书 PIN（pinSHA256 → tls-fingerprint）：下游 substore producer 统一从 tls-fingerprint 读取
	// （clash/clashmeta 再转 mihomo 的 fingerprint，loon 直接读 tls-fingerprint）。
	if pin := certFingerprint(queryParams); pin != "" {
		node["tls-fingerprint"] = pin
	}
	// Xray 的 hysteria2 分享链接可带 fm=(finalmask:UDP 自定义包头 / quicParams 等),不存的话
	// 导入后少了伪装头,服务端不认,节点连不上(妙妙屋X #1672)。上游 Sub-Store 的 hy2 解析器同样漏了。
	setFinalmask(node, queryParams["fm"])

	applyTlsSniFallback(node, "sni")

	return node, nil
}

// parseTuicURL parses tuic:// URL
func parseTuicURL(uri string) (map[string]any, error) {
	content := strings.TrimPrefix(uri, "tuic://")
	name := "TUIC Node"
	mainPart := content

	// Extract name
	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
	}

	// Extract query params
	var queryParams map[string]string
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		queryParams = parseQueryParams(mainPart[idx+1:])
		mainPart = mainPart[:idx]
	}
	mainPart = strings.TrimSuffix(mainPart, "/")

	// Parse uuid:password@server:port
	atIdx := strings.LastIndex(mainPart, "@")
	if atIdx == -1 {
		return nil, fmt.Errorf("invalid tuic url: missing @")
	}

	authPart := unescapeKeepPlus(mainPart[:atIdx])
	serverPart := mainPart[atIdx+1:]

	var uuid, password string
	colonIdx := strings.Index(authPart, ":")
	if colonIdx != -1 {
		uuid = authPart[:colonIdx]
		password = authPart[colonIdx+1:]
	} else {
		uuid = authPart
		password = queryParams["password"]
	}

	server, port := parseServerPortWithDefault(serverPart, 0)

	node := map[string]any{
		"name":     name,
		"type":     "tuic",
		"server":   server,
		"port":     port,
		"uuid":     uuid,
		"password": password,
		"udp":      true,
	}

	// SNI (支持显式空字符串)
	if sni, ok := queryParams["sni"]; ok {
		node["sni"] = safeDecodeURIComponent(sni)
	}
	applyTlsSniFallback(node, "sni")

	// ALPN
	if alpn := queryParams["alpn"]; alpn != "" {
		node["alpn"] = strings.Split(alpn, ",")
	} else {
		node["alpn"] = []string{"h3"}
	}

	// Skip cert verify
	scv, _ := skipCertVerify(queryParams)
	node["skip-cert-verify"] = scv

	// Congestion controller
	if cc := queryParams["congestion_control"]; cc != "" {
		node["congestion-controller"] = cc
	} else {
		node["congestion-controller"] = "bbr"
	}

	// UDP relay mode
	if urm := queryParams["udp_relay_mode"]; urm != "" {
		node["udp-relay-mode"] = urm
	} else {
		node["udp-relay-mode"] = "native"
	}

	// TUIC 布尔特性（命中才写，支持下划线/连字符两种 key 名）
	if v, ok := boolFromAliases(queryParams, "disable_sni", "disable-sni"); ok {
		node["disable-sni"] = v
	}
	if v, ok := boolFromAliases(queryParams, "fast_open", "fast-open"); ok {
		node["fast-open"] = v
	}
	if v, ok := boolFromAliases(queryParams, "reduce_rtt", "reduce-rtt"); ok {
		node["reduce-rtt"] = v
	}
	if v, ok := boolFromAliases(queryParams, "udp_over_stream", "udp-over-stream"); ok {
		node["udp-over-stream"] = v
	}

	return node, nil
}

// parseAnytlsURL parses anytls:// URL
func parseAnytlsURL(uri string) (map[string]any, error) {
	content := strings.TrimPrefix(uri, "anytls://")
	name := "AnyTLS Node"
	mainPart := content

	// Extract name
	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
	}

	// Extract query params
	var queryParams map[string]string
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		queryParams = parseQueryParams(mainPart[idx+1:])
		mainPart = mainPart[:idx]
	}
	mainPart = strings.TrimSuffix(mainPart, "/")

	// Parse password@server:port
	atIdx := strings.LastIndex(mainPart, "@")
	if atIdx == -1 {
		return nil, fmt.Errorf("invalid anytls url: missing @")
	}

	// 导出端用 url.PathEscape,这里对应解 %XX('+' 保持字面量)
	password := unescapeKeepPlus(mainPart[:atIdx])
	serverPart := mainPart[atIdx+1:]

	server, port := parseServerPortWithDefault(serverPart, 443)

	node := map[string]any{
		"name":     name,
		"type":     "anytls",
		"server":   server,
		"port":     port,
		"password": password,
		"udp":      true,
	}

	// SNI (支持显式空字符串)
	if sni, ok := queryParams["sni"]; ok {
		node["sni"] = safeDecodeURIComponent(sni)
	} else if peer, ok := queryParams["peer"]; ok {
		node["sni"] = safeDecodeURIComponent(peer)
	}
	applyTlsSniFallback(node, "sni")

	// ALPN
	if alpn := queryParams["alpn"]; alpn != "" {
		node["alpn"] = strings.Split(alpn, ",")
	}

	// Skip cert verify
	scv, _ := skipCertVerify(queryParams)
	node["skip-cert-verify"] = scv

	// pcs / 其它证书指纹别名 → tls-fingerprint,与 encodeAnyTLS 往返一致。
	if pin := certFingerprint(queryParams); pin != "" {
		node["tls-fingerprint"] = pin
	}

	// Client fingerprint
	if fp := queryParams["fp"]; fp != "" {
		node["client-fingerprint"] = fp
	}

	// AnyTLS specific options
	if v := queryParams["idleSessionCheckInterval"]; v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			node["idle-session-check-interval"] = i
		}
	}
	if v := queryParams["idleSessionTimeout"]; v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			node["idle-session-timeout"] = i
		}
	}
	if v := queryParams["minIdleSession"]; v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			node["min-idle-session"] = i
		}
	}

	// 对齐 Sub-Store 的 URI_AnyTLS: 把同一条 URI 交给 VLESS 解析器再解一遍,
	// 借它拿到 reality-opts / network / security 三项(本函数自己不解析 REALITY)。
	// 这不只是为了补全字段: Sub-Store 在存在 reality-opts 时刻意保留 network="tcp",
	// 下游 clashmeta/stash/loon 正是靠这个标记剔除自己不支持的 AnyTLS+REALITY 组合
	// (mihomo 官方声明不支持该组合且不打算支持), 只放行 sing-box。少了这个标记,
	// 带 REALITY 的节点会被错误下发给这些客户端。
	if vlessNode, verr := parseVlessURL("vless://" + content); verr == nil {
		if ro := vlessNode["reality-opts"]; ro != nil {
			node["reality-opts"] = ro
		}
		if nw, ok := vlessNode["network"].(string); ok && nw != "" {
			node["network"] = nw
		}
		if sec, ok := vlessNode["security"].(string); ok && sec != "" {
			node["security"] = sec
		}
	}

	// Sub-Store: network 为 tcp 且没有 reality-opts 时, 抹掉 network/security,
	// 使普通 AnyTLS 节点不带多余标记, 各客户端照常下发。
	if nw, _ := node["network"].(string); nw == "tcp" && node["reality-opts"] == nil {
		delete(node, "network")
		delete(node, "security")
	}

	return node, nil
}

// parseMiuURL parses miu:// URL —— 妙妙屋自有协议(MeowX / meowC 客户端与 fork 的 xray、mihomo 支持)。
//
//	miu://<psk>@server:port/?sni=…&fp=…&security=reality&pbk=…&sid=…&insecure=1&alpn=h2,http/1.1&udp=1#name
//
// 形态与 anytls:// 相同,凭据字段是 psk(base64 或 ≥16 字节原文;认证用的是字符串本身的 sha256,
// 所以这里不解码、不改写,只把导出端的 %XX 解回来)。传输恒为 TCP + TLS / REALITY。
func parseMiuURL(uri string) (map[string]any, error) {
	content := strings.TrimPrefix(uri, "miu://")
	name := "Miu Node"
	mainPart := content
	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
	}
	var queryParams map[string]string
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		queryParams = parseQueryParams(mainPart[idx+1:])
		mainPart = mainPart[:idx]
	}
	mainPart = strings.TrimSuffix(mainPart, "/")

	atIdx := strings.LastIndex(mainPart, "@")
	if atIdx == -1 {
		return nil, fmt.Errorf("invalid miu url: missing @")
	}
	psk := unescapeKeepPlus(mainPart[:atIdx])
	if psk == "" {
		return nil, fmt.Errorf("invalid miu url: empty psk")
	}
	server, port := parseServerPortWithDefault(mainPart[atIdx+1:], 443)

	node := map[string]any{
		"name":   name,
		"type":   "miu",
		"server": server,
		"port":   port,
		"psk":    psk,
		"udp":    queryParams["udp"] != "0",
	}
	if sni, ok := queryParams["sni"]; ok {
		node["sni"] = safeDecodeURIComponent(sni)
	} else if peer, ok := queryParams["peer"]; ok {
		node["sni"] = safeDecodeURIComponent(peer)
	}
	applyTlsSniFallback(node, "sni")
	if alpn := queryParams["alpn"]; alpn != "" {
		node["alpn"] = strings.Split(safeDecodeURIComponent(alpn), ",")
	}
	scv, _ := skipCertVerify(queryParams)
	node["skip-cert-verify"] = scv
	if fp := queryParams["fp"]; fp != "" {
		node["client-fingerprint"] = fp
	}
	// 服务端证书指纹(pcs 等写法 → tls-fingerprint),与导出一侧对应。
	if pin := certFingerprint(queryParams); pin != "" {
		node["tls-fingerprint"] = pin
	}
	if v := queryParams["idleSessionTimeout"]; v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			node["idle-session-timeout"] = i
		}
	}
	if v := queryParams["minIdleSession"]; v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			node["min-idle-session"] = i
		}
	}
	// REALITY 三项(security / pbk / sid)借 VLESS 解析器取,写法同 parseAnytlsURL。
	if vlessNode, verr := parseVlessURL("vless://" + content); verr == nil {
		if ro := vlessNode["reality-opts"]; ro != nil {
			node["reality-opts"] = ro
		}
	}
	return node, nil
}

// parseWireGuardURL parses wireguard:// or wg:// URL
func parseWireGuardURL(uri string) (map[string]any, error) {
	content := regexp.MustCompile(`^(wireguard|wg)://`).ReplaceAllString(uri, "")

	// Parse URL parts with regex
	re := regexp.MustCompile(`^((.*?)@)?(.*?)(:(\d+))?\/?(\?(.*?))?(?:#(.*?))?$`)
	match := re.FindStringSubmatch(content)
	if match == nil {
		return nil, fmt.Errorf("invalid wireguard url")
	}

	// 私钥是标准 base64,约一半含 '+'。QueryUnescape 会把 '+' 变成空格,密钥当场作废;
	// 我们自己导出的 URI(uri.go 用 PathEscape)也就导不回来。这里按 RFC 3986 只解 %XX。
	privateKey := unescapeKeepPlus(match[2])
	server := match[3]
	port := 51820
	if match[5] != "" {
		port, _ = strconv.Atoi(match[5])
	}
	server, port = normalizeWireGuardHost(server, match[5], port)
	addons := match[7]
	name := match[8]
	if name != "" {
		// 片段不是表单编码,'+' 是字面量(与上游 Sub-Store 的 decodeURIComponent 一致)。
		// QueryUnescape 会把 'WG+HK' 解成 'WG HK',自己导出的 URI 也就导不回来。
		name = unescapeKeepPlus(name)
	} else {
		name = fmt.Sprintf("WireGuard %s:%d", server, port)
	}

	node := map[string]any{
		"type":        "wireguard",
		"name":        name,
		"server":      server,
		"port":        port,
		"private-key": privateKey,
		"udp":         true,
	}

	// Parse addons
	for _, addon := range strings.Split(addons, "&") {
		if addon == "" {
			continue
		}
		kv := strings.SplitN(addon, "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.ToLower(strings.ReplaceAll(kv[0], "_", "-"))
		value, _ := url.QueryUnescape(kv[1])
		if isWireGuardKeyParam(key) {
			// 密钥类参数里的 '+' 是 base64 字符,不是空格(未转义的 publickey=Zz+y= 很常见)
			value = unescapeKeepPlus(kv[1])
		}

		switch key {
		case "reserved":
			parts := strings.Split(value, ",")
			if len(parts) == 3 {
				reserved := make([]int, 3)
				for i, p := range parts {
					reserved[i], _ = strconv.Atoi(strings.TrimSpace(p))
				}
				node["reserved"] = reserved
			}
		case "address", "ip":
			for _, ip := range strings.Split(value, ",") {
				ip = strings.TrimSpace(ip)
				ip = regexp.MustCompile(`/\d+$`).ReplaceAllString(ip, "")
				ip = strings.TrimPrefix(ip, "[")
				ip = strings.TrimSuffix(ip, "]")
				if isIPv4(ip) {
					node["ip"] = ip
				} else if isIPv6(ip) {
					node["ipv6"] = ip
				}
			}
		case "mtu":
			node["mtu"], _ = strconv.Atoi(value)
		case "publickey":
			node["public-key"] = value
		case "privatekey":
			node["private-key"] = value
		case "presharedkey", "preshared-key", "pre-shared-key":
			// 统一写 pre-shared-key（URI 常见无连字符写法 presharedkey 否则会透传成下游不认的 key）
			node["pre-shared-key"] = value
		case "udp":
			node["udp"] = value == "true" || value == "1"
		case "allowed-ips":
			if ips := splitWireGuardURIList(value); len(ips) > 0 {
				node["allowed-ips"] = ips
			}
		case "dns":
			// mihomo 的 dns 是列表,原样存成逗号串会输出成标量。用 []interface{}(YAML 读回来的
			// 形态):Loon / Egern / Surge 的 WG dns 处理只认这个类型和字符串,不认 []string。
			if servers := splitWireGuardURIList(value); len(servers) > 0 {
				list := make([]interface{}, len(servers))
				for i, s := range servers {
					list[i] = s
				}
				node["dns"] = list
			}
		default:
			if key != "name" && key != "type" && key != "server" && key != "port" && key != "private-key" && key != "flag" {
				node[key] = value
			}
		}
	}

	return node, nil
}

// unescapeKeepPlus 按 RFC 3986 解 %XX,'+' 保持字面量(对应 JS 的 decodeURIComponent)。
// 解码失败时原样返回,不把整个值丢成空串。
func unescapeKeepPlus(s string) string {
	if v, err := url.PathUnescape(s); err == nil {
		return v
	}
	return s
}

// splitWireGuardURIList 把 wireguard:// 里的列表参数拆开。认 `a,b`(uri.go 导出的写法,与前端
// encodeURIComponent(数组) 一致)、`[a,b]`,以及 v0.2.7 按 %v 导出的 `[a b]`。
func splitWireGuardURIList(value string) []string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = value[1 : len(value)-1]
	}
	return strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
}

// isWireGuardKeyParam 判断 wireguard:// 的参数是不是密钥(base64,可能含 '+' '/' '=')。
func isWireGuardKeyParam(key string) bool {
	switch key {
	case "publickey", "public-key", "privatekey", "private-key",
		"presharedkey", "preshared-key", "pre-shared-key":
		return true
	}
	return false
}

// normalizeWireGuardHost 处理 IPv6 主机:`[v6]:port` 去掉方括号;没加方括号也没写端口的
// v6(`@2001:db8::1/?`)会被正则把最后一段当成端口,认出来后还原成主机、端口回落默认值。
func normalizeWireGuardHost(server, rawPort string, port int) (string, int) {
	if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") {
		return server[1 : len(server)-1], port
	}
	if rawPort != "" && strings.Contains(server, ":") {
		if _, err := netip.ParseAddr(server); err != nil {
			if addr, err := netip.ParseAddr(server + ":" + rawPort); err == nil && addr.Is6() {
				return server + ":" + rawPort, 51820
			}
		}
	}
	return server, port
}

// parseHTTPURL parses http:// or https:// proxy URL
func parseHTTPURL(uri string) (map[string]any, error) {
	isTLS := strings.HasPrefix(uri, "https://")
	content := uri
	if isTLS {
		content = strings.TrimPrefix(uri, "https://")
	} else {
		content = strings.TrimPrefix(uri, "http://")
	}

	name := ""
	mainPart := content

	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
	}

	var queryParams map[string]string
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		queryParams = parseQueryParams(mainPart[idx+1:])
		mainPart = mainPart[:idx]
	}

	var username, password string
	var serverPart string

	if atIdx := strings.LastIndex(mainPart, "@"); atIdx != -1 {
		authPart := mainPart[:atIdx]
		serverPart = mainPart[atIdx+1:]
		if colonIdx := strings.Index(authPart, ":"); colonIdx != -1 {
			username = unescapeKeepPlus(authPart[:colonIdx])
			password = unescapeKeepPlus(authPart[colonIdx+1:])
		} else {
			username = unescapeKeepPlus(authPart)
		}
	} else {
		serverPart = mainPart
	}

	defaultPort := 80
	if isTLS {
		defaultPort = 443
	}
	server, port := parseServerPortWithDefault(serverPart, defaultPort)

	if name == "" {
		name = fmt.Sprintf("%s:%d", server, port)
	}

	node := map[string]any{
		"name":     name,
		"type":     "http",
		"server":   server,
		"port":     port,
		"username": username,
		"password": password,
	}
	if isTLS {
		node["tls"] = true
		// https:// 的客户端指纹:fp= 或 client-fingerprint=(上游 eb8c97a2,只在 TLS 时读)
		if fp := firstNonEmpty(queryParams, "fp", "client-fingerprint"); fp != "" {
			node["client-fingerprint"] = fp
		}
	}
	return node, nil
}

// parseNaiveURL parses naive+https:// or naive:// URL
func parseNaiveURL(uri string) (map[string]any, error) {
	content := regexp.MustCompile(`^naive(\+https?)?://`).ReplaceAllString(uri, "")
	name := "Naive Node"
	mainPart := content

	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
	}

	var queryParams map[string]string
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		queryParams = parseQueryParams(mainPart[idx+1:])
		mainPart = mainPart[:idx]
	}
	mainPart = strings.TrimSuffix(mainPart, "/")

	atIdx := strings.LastIndex(mainPart, "@")
	if atIdx == -1 {
		return nil, fmt.Errorf("invalid naive url: missing @")
	}

	authPart := mainPart[:atIdx]
	serverPart := mainPart[atIdx+1:]
	server, port := parseServerPortWithDefault(serverPart, 443)

	var username, password string
	if colonIdx := strings.Index(authPart, ":"); colonIdx != -1 {
		username = unescapeKeepPlus(authPart[:colonIdx])
		password = unescapeKeepPlus(authPart[colonIdx+1:])
	} else {
		username = unescapeKeepPlus(authPart)
	}

	node := map[string]any{
		"name":     name,
		"type":     "naive",
		"server":   server,
		"port":     port,
		"username": username,
		"password": password,
	}

	if sni := queryParams["sni"]; sni != "" {
		node["sni"] = safeDecodeURIComponent(sni)
	}
	if queryParams["uot"] == "1" {
		// mihomo 要 udp 与 udp-over-tcp 都开才转 UDP
		node["udp"] = true
		node["udp-over-tcp"] = true
	}
	// HTTP 头（header=key:value → extra-headers，取自 proxy_provider_serve 实现）
	if header := queryParams["header"]; header != "" {
		if idx := strings.Index(header, ":"); idx != -1 {
			key := strings.TrimSpace(header[:idx])
			val := strings.TrimSpace(header[idx+1:])
			node["extra-headers"] = map[string]any{key: val}
		}
	}

	return node, nil
}

// parseMieruURL parses mieru:// / mierus:// URL
//
// 官方客户端导出的链接长这样(#115),与社区常见写法有三处不同,逐一在下面处理:
//
//		mierus://user:pass@1.2.3.4?handshake-mode=HANDSHAKE_NO_WAIT&mtu=1400
//		   &multiplexing=MULTIPLEXING_OFF&port=11211&profile=default&protocol=TCP
//
//	  - scheme 带 s
//	  - **端口在 query 里**,host 段只有地址 —— 按老写法解析出来端口是 0,节点连不上
//	  - 传输协议叫 protocol,不叫 transport
func parseMieruURL(uri string) (map[string]any, error) {
	nodes, err := parseMieruURLAll(uri)
	if err != nil {
		return nil, err
	}
	return nodes[0], nil
}

// parseMieruURLAll 解析 mieru:// / mierus://,链接里的每组端口 / 协议各出一个节点。
//
// 官方简单链接的 port / protocol 可以重复出现、按顺序一一配对(一个 profile 绑多个端口)。
// 上游 Sub-Store(a86bbca9)拆成多个节点,名字写成「名字:端口/协议」,任一组不合法整条链接作废;
// 这里一样。原来按 map 读参数,多组时只剩最后一组。Parse 只能返回一个节点,取第一组;
// ParseSubscription 全部拆开。host 段带了端口、或 query 里只有一个 port 时仍是单个节点,写法同前。
func parseMieruURLAll(uri string) ([]map[string]any, error) {
	content := strings.TrimPrefix(strings.TrimPrefix(uri, "mierus://"), "mieru://")
	name := ""
	mainPart := content

	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
	}

	var values map[string][]string
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		values = parseQueryValues(mainPart[idx+1:])
		mainPart = mainPart[:idx]
	}
	// 同名参数取第一个(以前取最后一个)
	queryParams := make(map[string]string, len(values))
	for k, v := range values {
		queryParams[k] = v[0]
	}
	mainPart = strings.TrimSuffix(mainPart, "/")

	atIdx := strings.LastIndex(mainPart, "@")
	if atIdx == -1 {
		return nil, fmt.Errorf("invalid mieru url: missing @")
	}

	authPart := mainPart[:atIdx]
	serverPart := mainPart[atIdx+1:]
	server, port := parseServerPortWithDefault(serverPart, 0)

	// transport 只有 TCP / UDP 两个合法值(下游按它决定 xray 入站网络类型),一律转大写
	// (上游 b711e331:Shadowrocket 写小写的 tcp)。官方链接里叫 protocol,社区写法叫 transport,
	// 都写了以 protocol 为准(与上游一致)。原先的 handshake-mode 兜底是错的 ——
	// HANDSHAKE_NO_WAIT 之类根本不是传输方式,塞进去等于写了个无效值。
	var bindings []mieruBinding
	ports := values["port"]
	if port == 0 && len(ports) > 1 {
		protocols := values["protocol"]
		if len(protocols) == 0 {
			protocols = values["transport"]
		}
		if len(protocols) != len(ports) {
			return nil, fmt.Errorf("invalid mieru url: %d 个 port 对 %d 个 protocol", len(ports), len(protocols))
		}
		for i, raw := range ports {
			p, r, ok := mieruQueryPort(raw)
			transport := strings.ToUpper(strings.TrimSpace(protocols[i]))
			if !ok || (transport != "TCP" && transport != "UDP") {
				return nil, fmt.Errorf("invalid mieru url: 端口绑定 %s/%s 不合法", raw, protocols[i])
			}
			bindings = append(bindings, mieruBinding{raw: raw, port: p, portRange: r, transport: transport})
		}
	} else {
		// host 段没带端口时从 query 取 —— 官方导出的链接就是这么写的。
		// host 段带了就以它为准:那是更具体的写法,不该被 query 覆盖。
		portRange := queryParams["port-range"]
		if port == 0 {
			// 官方简单链接的 port 也可以是端口范围:节点端口取第一个,范围放进 port-range
			if p, r, ok := mieruQueryPort(queryParams["port"]); ok {
				port = p
				if portRange == "" {
					portRange = r
				}
			}
		}
		transport := strings.ToUpper(firstNonEmpty(queryParams, "protocol", "transport"))
		if transport == "" {
			transport = "TCP"
		}
		bindings = []mieruBinding{{port: port, portRange: portRange, transport: transport}}
	}

	// 官方简单链接没有 #名字,profile 就是名字。
	if name == "" {
		name = queryParams["profile"]
	}
	if name == "" {
		name = "Mieru Node"
	}

	// 先按第一个 ':' 切再各自解 %XX:用户名里的 ':' 编码成 %3A(url.UserPassword 就这么写),
	// 先解码再切会切错(上游同样是先切后解)
	var username, password string
	if user, pass, ok := strings.Cut(authPart, ":"); ok {
		username = unescapeKeepPlus(user)
		password = unescapeKeepPlus(pass)
	} else {
		username = unescapeKeepPlus(authPart)
	}

	nodes := make([]map[string]any, 0, len(bindings))
	for _, b := range bindings {
		node := map[string]any{
			"name":      name,
			"type":      "mieru",
			"server":    server,
			"port":      b.port,
			"username":  username,
			"password":  password,
			"transport": b.transport,
		}
		if len(bindings) > 1 {
			node["name"] = fmt.Sprintf("%s:%s/%s", name, b.raw, b.transport)
		}

		if v := queryParams["multiplexing"]; v != "" {
			node["multiplexing"] = v
		} else {
			node["multiplexing"] = "MULTIPLEXING_LOW"
		}

		if v := queryParams["mtu"]; v != "" {
			if mtu, err := strconv.Atoi(v); err == nil {
				node["mtu"] = mtu
			}
		}
		if b.portRange != "" {
			node["port-range"] = b.portRange
		}
		if v := queryParams["traffic-pattern"]; v != "" {
			node["traffic-pattern"] = v
		}
		if v := queryParams["handshake-mode"]; v != "" {
			node["handshake-mode"] = v
		}
		// mieru 本身支持 UDP over TCP,但 mihomo 要节点上显式写 udp: true 才会把 UDP 流量交给它
		// (iluobei/miaomiaowu#130)。和 vmess / trojan 等协议一样默认打开;链接里明确写了
		// udp=0 / udp=false 才关。官方简单链接没有这个参数,是社区写法。
		udpParam := strings.ToLower(queryParams["udp"])
		node["udp"] = udpParam != "0" && udpParam != "false"
		nodes = append(nodes, node)
	}
	return nodes, nil
}

// mieruBinding mierus:// 的一组端口绑定(raw 是链接里的原始写法,拼名字用)。
type mieruBinding struct {
	raw       string
	port      int
	portRange string
	transport string
}

var mieruPortRe = regexp.MustCompile(`^\d+(-\d+)?$`)

// mieruQueryPort query 里的 port:单个端口,或「起-止」端口范围(节点端口取起点,范围另存进 port-range)。
func mieruQueryPort(raw string) (port int, portRange string, ok bool) {
	if !mieruPortRe.MatchString(raw) {
		return 0, "", false
	}
	lo, hi, isRange := strings.Cut(raw, "-")
	a, _ := strconv.Atoi(lo)
	if a <= 0 || a > 65535 {
		return 0, "", false
	}
	if !isRange {
		return a, "", true
	}
	b, _ := strconv.Atoi(hi)
	if b < a || b > 65535 {
		return 0, "", false
	}
	return a, raw, true
}

// parseQueryValues 同 parseQueryParams,但保留同名参数的全部取值(按出现顺序)。
func parseQueryValues(query string) map[string][]string {
	values := make(map[string][]string)
	for _, pair := range strings.Split(query, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		key, _ := url.QueryUnescape(k)
		value, _ := url.QueryUnescape(v)
		values[key] = append(values[key], value)
	}
	return values
}

func parseSnellURL(uri string) (map[string]any, error) {
	content := strings.TrimPrefix(uri, "snell://")
	name := "Snell Node"
	mainPart := content

	if idx := strings.LastIndex(content, "#"); idx != -1 {
		mainPart = content[:idx]
		name, _ = url.QueryUnescape(content[idx+1:])
	}

	var queryParams map[string]string
	if idx := strings.Index(mainPart, "?"); idx != -1 {
		queryParams = parseQueryParams(mainPart[idx+1:])
		mainPart = mainPart[:idx]
	}

	atIdx := strings.LastIndex(mainPart, "@")
	if atIdx == -1 {
		return nil, fmt.Errorf("invalid snell url: missing @")
	}

	password := mainPart[:atIdx]
	serverPart := mainPart[atIdx+1:]
	server, port := parseServerPortWithDefault(serverPart, 0)

	node := map[string]any{
		"name":   name,
		"type":   "snell",
		"server": server,
		"port":   port,
		"psk":    password,
	}

	if v := queryParams["version"]; v != "" {
		if ver, err := strconv.Atoi(v); err == nil {
			node["version"] = ver
		}
	} else {
		node["version"] = 4
	}

	if obfs := queryParams["obfs"]; obfs != "" && obfs != "none" {
		obfsOpts := map[string]any{"mode": obfs}
		if host := queryParams["obfs-host"]; host != "" {
			obfsOpts["host"] = host
		} else if host := queryParams["obfs-hostname"]; host != "" {
			obfsOpts["host"] = host
		}
		node["obfs-opts"] = obfsOpts
	}

	return node, nil
}

// Parse parses a single proxy URL and returns Clash format
func Parse(uri string) (map[string]any, error) {
	uri = strings.TrimSpace(uri)

	switch {
	case strings.HasPrefix(uri, "vmess://"):
		return parseVmessURL(uri)
	case strings.HasPrefix(uri, "ssr://"):
		return parseShadowsocksRURL(uri)
	case strings.HasPrefix(uri, "ss://"):
		return parseShadowsocksURL(uri)
	case strings.HasPrefix(uri, "socks://"), strings.HasPrefix(uri, "socks5://"):
		return parseSocksURL(uri)
	case strings.HasPrefix(uri, "trojan://"):
		return parseTrojanURL(uri)
	case strings.HasPrefix(uri, "vless://"):
		return parseVlessURL(uri)
	case strings.HasPrefix(uri, "hysteria://"):
		return parseHysteriaURL(uri)
	case strings.HasPrefix(uri, "hy2://"), strings.HasPrefix(uri, "hysteria2://"):
		return parseHysteria2URL(uri)
	case strings.HasPrefix(uri, "tuic://"):
		return parseTuicURL(uri)
	case strings.HasPrefix(uri, "anytls://"):
		return parseAnytlsURL(uri)
	case strings.HasPrefix(uri, "miu://"):
		return parseMiuURL(uri)
	case strings.HasPrefix(uri, "xwan://"):
		return parseXwanURL(uri)
	case strings.HasPrefix(uri, "wireguard://"), strings.HasPrefix(uri, "wg://"):
		return parseWireGuardURL(uri)
	case strings.HasPrefix(uri, "http://"), strings.HasPrefix(uri, "https://"):
		return parseHTTPURL(uri)
	case strings.HasPrefix(uri, "naive://"), strings.HasPrefix(uri, "naive+https://"), strings.HasPrefix(uri, "naive+http://"):
		return parseNaiveURL(uri)
	// mieru 官方客户端导出的链接用的是 mierus://(带 s),社区里两种写法都在流传。
	// 只认 mieru:// 的话,官方导出的链接直接「不支持的协议」被丢掉(许可证站 #115)。
	case strings.HasPrefix(uri, "mieru://"), strings.HasPrefix(uri, "mierus://"):
		return parseMieruURL(uri)
	case strings.HasPrefix(uri, "snell://"):
		return parseSnellURL(uri)
	case strings.HasPrefix(uri, "ssh://"):
		return parseSSHURL(uri)
	default:
		return nil, fmt.Errorf("unsupported protocol: %s", uri)
	}
}

// parseAll 同 Parse,但一条链接可以出多个节点(目前只有 mierus:// 的多端口绑定)。
func parseAll(uri string) ([]map[string]any, error) {
	uri = strings.TrimSpace(uri)
	if strings.HasPrefix(uri, "mieru://") || strings.HasPrefix(uri, "mierus://") {
		return parseMieruURLAll(uri)
	}
	node, err := Parse(uri)
	if err != nil {
		return nil, err
	}
	return []map[string]any{node}, nil
}

// ParseSubscription parses v2ray format subscription content (base64 encoded URIs)
// Returns a list of Clash format proxies
func ParseSubscription(content string) ([]map[string]any, error) {
	// Try to decode base64
	decoded, err := base64DecodeURLSafe(content)
	if err != nil || !strings.Contains(decoded, "://") {
		// If decoding fails or doesn't look like URIs, assume it's already plain text
		decoded = content
	}

	// Split by newlines
	lines := strings.Split(decoded, "\n")
	var proxies []map[string]any

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if strings.Contains(line, "://") {
			nodes, err := parseAll(line)
			if err != nil {
				continue
			}
			proxies = append(proxies, nodes...)
			continue
		}

		// 非 URI 行尝试按 Surge INI 行解析(目前仅 snell)
		if node := parseSurgeLine(line); node != nil {
			proxies = append(proxies, node)
		}
	}

	return proxies, nil
}

// Helper functions
// applyWSEarlyData 把独立的 ed query 参数写入 ws-opts 的 early-data 字段。
// path 内嵌的 ?ed= 由下游 producer 从 path 自行提取，这里只补独立的 ed / eh 参数。
func applyWSEarlyData(wsOpts map[string]any, params map[string]string) {
	ed := params["ed"]
	if ed == "" {
		return
	}
	if n, err := strconv.Atoi(ed); err == nil && n > 0 {
		wsOpts["max-early-data"] = n
		hdr := params["eh"]
		if hdr == "" {
			hdr = "Sec-WebSocket-Protocol"
		}
		wsOpts["early-data-header-name"] = hdr
	}
}

// splitHostList 把逗号分隔的 host 拆成列表(去空白、去空项);没有时返回空列表。
func splitHostList(host string) []string {
	hosts := []string{}
	for _, h := range strings.Split(host, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

func getString(m map[string]any, key string, defaultVal string) string {
	if v, ok := m[key]; ok {
		switch val := v.(type) {
		case string:
			return val
		case float64:
			return strconv.FormatFloat(val, 'f', -1, 64)
		case int:
			return strconv.Itoa(val)
		default:
			return fmt.Sprintf("%v", val)
		}
	}
	return defaultVal
}

func getInt(m map[string]any, key string, defaultVal int) int {
	if v, ok := m[key]; ok {
		switch val := v.(type) {
		case float64:
			return int(val)
		case int:
			return val
		case string:
			if i, err := strconv.Atoi(val); err == nil {
				return i
			}
		}
	}
	return defaultVal
}

func parseServerPortWithDefault(serverPart string, defaultPort int) (string, int) {
	var server string
	var port int

	if strings.HasPrefix(serverPart, "[") {
		// IPv6
		closeBracket := strings.Index(serverPart, "]")
		if closeBracket != -1 {
			server = serverPart[1:closeBracket]
			portPart := serverPart[closeBracket+1:]
			if strings.HasPrefix(portPart, ":") {
				port, _ = strconv.Atoi(portPart[1:])
			}
		}
	} else {
		parts := strings.Split(serverPart, ":")
		server = parts[0]
		if len(parts) > 1 {
			port, _ = strconv.Atoi(parts[1])
		}
	}

	if port == 0 {
		port = defaultPort
	}

	return server, port
}

// portHopRe 匹配端口跳跃写法：单个范围或逗号分隔的端口/范围列表（如 20000-30000、443,20000-30000）。
var portHopRe = regexp.MustCompile(`^\d+(-\d+)?(,\d+(-\d+)?)*$`)

// parseServerPortHop 解析 host:port，port 段允许端口跳跃写法：
// port 取第一个端口/范围起点，hopPorts 返回完整端口串；普通单端口时 hopPorts 为空。
func parseServerPortHop(serverPart string) (server string, port int, hopPorts string) {
	hostPart, portPart := serverPart, ""
	if strings.HasPrefix(serverPart, "[") {
		if i := strings.Index(serverPart, "]"); i != -1 && strings.HasPrefix(serverPart[i+1:], ":") {
			hostPart, portPart = serverPart[:i+1], serverPart[i+2:]
		}
	} else if i := strings.Index(serverPart, ":"); i != -1 {
		hostPart, portPart = serverPart[:i], serverPart[i+1:]
	}
	if !strings.ContainsAny(portPart, ",-") || !portHopRe.MatchString(portPart) {
		server, port = parseServerPortWithDefault(serverPart, 0)
		return server, port, ""
	}
	server, _ = parseServerPortWithDefault(hostPart, 0)
	first := strings.FieldsFunc(portPart, func(r rune) bool { return r == ',' || r == '-' })
	port, _ = strconv.Atoi(first[0])
	return server, port, portPart
}

func isIPv4(s string) bool {
	re := regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}$`)
	if !re.MatchString(s) {
		return false
	}
	parts := strings.Split(s, ".")
	for _, p := range parts {
		n, _ := strconv.Atoi(p)
		if n < 0 || n > 255 {
			return false
		}
	}
	return true
}

func isIPv6(s string) bool {
	re := regexp.MustCompile(`^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$`)
	return re.MatchString(s) ||
		regexp.MustCompile(`^::([0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}$`).MatchString(s) ||
		regexp.MustCompile(`^([0-9a-fA-F]{1,4}:){1,6}:$`).MatchString(s) ||
		s == "::"
}

func isIP(s string) bool {
	normalized := strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	return isIPv4(normalized) || isIPv6(normalized)
}

// isFalseFlag URI 查询参数里表示「关」的写法:0 / false / off(不区分大小写)
func isFalseFlag(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "off":
		return true
	}
	return false
}
