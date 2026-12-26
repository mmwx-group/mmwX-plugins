package substore

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// ClashMetaProducer implements the Producer interface for ClashMeta format
type ClashMetaProducer struct {
	producerType string
	helper       *ProxyHelper
}

// NewClashMetaProducer creates a new ClashMeta producer
func NewClashMetaProducer() *ClashMetaProducer {
	return &ClashMetaProducer{
		producerType: "clashmeta",
		helper:       NewProxyHelper(),
	}
}

// GetType returns the producer type
func (p *ClashMetaProducer) GetType() string {
	return p.producerType
}

// IP version mapping
var ipVersionMapping = map[string]string{
	"dual":      "dual",
	"v4-only":   "ipv4",
	"v6-only":   "ipv6",
	"prefer-v4": "ipv4-prefer",
	"prefer-v6": "ipv6-prefer",
}

// Produce converts proxies to ClashMeta format
func (p *ClashMetaProducer) Produce(proxies []Proxy, outputType string, opts *ProduceOptions) (interface{}, error) {
	if opts == nil {
		opts = &ProduceOptions{}
	}

	// Supported ciphers for Shadowsocks in ClashMeta
	supportedSSCiphers := map[string]bool{
		"aes-128-ctr":                   true,
		"aes-192-ctr":                   true,
		"aes-256-ctr":                   true,
		"aes-128-cfb":                   true,
		"aes-192-cfb":                   true,
		"aes-256-cfb":                   true,
		"aes-128-gcm":                   true,
		"aes-192-gcm":                   true,
		"aes-256-gcm":                   true,
		"aes-128-ccm":                   true,
		"aes-192-ccm":                   true,
		"aes-256-ccm":                   true,
		"aes-128-gcm-siv":               true,
		"aes-256-gcm-siv":               true,
		"chacha20-ietf":                 true,
		"chacha20":                      true,
		"xchacha20":                     true,
		"chacha20-ietf-poly1305":        true,
		"xchacha20-ietf-poly1305":       true,
		"chacha8-ietf-poly1305":         true,
		"xchacha8-ietf-poly1305":        true,
		"2022-blake3-aes-128-gcm":       true,
		"2022-blake3-aes-256-gcm":       true,
		"2022-blake3-chacha20-poly1305": true,
		"lea-128-gcm":                   true,
		"lea-192-gcm":                   true,
		"lea-256-gcm":                   true,
		"rabbit128-poly1305":            true,
		"aegis-128l":                    true,
		"aegis-256":                     true,
		"aez-384":                       true,
		"deoxys-ii-256-128":             true,
		"rc4-md5":                       true,
		"none":                          true,
	}

	// Supported VMess ciphers for ClashMeta
	supportedVMessCiphers := map[string]bool{
		"auto":              true,
		"none":              true,
		"zero":              true,
		"aes-128-gcm":       true,
		"chacha20-poly1305": true,
	}

	// Filter proxies
	filtered := make([]Proxy, 0)
	for _, proxy := range proxies {
		proxyType := p.helper.GetProxyType(proxy)

		// Skip if include-unsupported-proxy is not set
		if !opts.IncludeUnsupportedProxy {
			// Trojan + gRPC 明文(h2c):mihomo 的 Trojan 没有不加密的写法,删掉 tls 就成了 TLS,只能跳过(上游 08b272c5)
			if isTrojanGrpcH2c(proxy) {
				continue
			}

			// Snell:mihomo 支持 v1–v6,v6 另有 PSK / mode / 混淆的限制(上游 e043346d,见 supportsMihomoSnell)
			if proxyType == "snell" && !supportsMihomoSnell(proxy) {
				continue
			}

			// Skip juicity (不被 ClashMeta 支持)
			if proxyType == "juicity" {
				continue
			}
			// NaiveProxy:mihomo 认 https / quic / http 三种,其余写法跳过(见 naive.go)
			if proxyType == "naive" && !supportsMihomoNaive(proxy) {
				continue
			}
			// Surge 的 MASQUE 写法 mihomo 不认(上游 bcfdd10e)
			if proxyType == "masque-surge" {
				continue
			}

			// Check SS cipher
			if proxyType == "ss" {
				cipher := GetString(proxy, "cipher")
				if !supportedSSCiphers[cipher] {
					continue
				}
			}

			// Check anytls with reality or unsupported network
			if proxyType == "anytls" {
				network := GetString(proxy, "network")
				if network != "" && network != "tcp" {
					continue
				}
				if network == "tcp" && IsPresent(proxy, "reality-opts") {
					continue
				}
			}

			// xhttp 只有 VLESS 能用(mihomo 的 xhttp-opts 原样输出;上游 Sub-Store 同样只滤掉非 VLESS)
			if GetString(proxy, "network") == "xhttp" && proxyType != "vless" {
				continue
			}
		}

		// EasyTier 组网节点:写得不对的跳过(见 easytier.go);整理后的字段都是 mihomo 认的
		if proxyType == "easytier" {
			if et, err := NormalizeEasyTier(proxy); err == nil {
				proxy = et
			} else if !opts.IncludeUnsupportedProxy {
				continue
			}
		}

		filtered = append(filtered, proxy)
	}

	// Transform proxies
	result := make([]Proxy, 0)
	for _, proxy := range filtered {
		transformed := p.helper.CloneProxy(proxy)
		proxyType := p.helper.GetProxyType(transformed)

		// Set default client-fingerprint for trojan, vmess, vless
		if proxyType == "trojan" || proxyType == "vmess" || proxyType == "vless" {
			if !IsPresent(transformed, "client-fingerprint") {
				transformed["client-fingerprint"] = "chrome"
			}
		}

		// Type-specific transformations
		switch proxyType {
		case "vmess":
			// Handle aead
			if IsPresent(transformed, "aead") {
				if GetBool(transformed, "aead") {
					transformed["alterId"] = 0
				}
				delete(transformed, "aead")
			}

			// Handle sni -> servername
			if IsPresent(transformed, "sni") {
				transformed["servername"] = GetString(transformed, "sni")
				delete(transformed, "sni")
			}

			// Handle cipher
			if IsPresent(transformed, "cipher") {
				cipher := GetString(transformed, "cipher")
				if !supportedVMessCiphers[cipher] {
					transformed["cipher"] = "auto"
				}
			}

		case "tuic":
			// Handle alpn
			if IsPresent(transformed, "alpn") {
				if alpn, ok := transformed["alpn"].(string); ok {
					transformed["alpn"] = []string{alpn}
				}
			}

			// Handle tfo -> fast-open
			if IsPresent(transformed, "tfo") && !IsPresent(transformed, "fast-open") {
				transformed["fast-open"] = GetBool(transformed, "tfo")
			}

			// Set default version if token is empty
			token := GetString(transformed, "token")
			if token == "" && !IsPresent(transformed, "version") {
				transformed["version"] = 5
			}

		case "naive":
			// internal 是给 sing-box 等生成器的中间层,字段留给它们自己换
			if outputType != "internal" {
				normalizeNaiveForMihomo(transformed)
			}

		case "mieru":
			// mihomo 规定 port 与 port-range 不能同时写:有范围就只留范围。
			if GetString(transformed, "port-range") != "" {
				delete(transformed, "port")
			}

		case "hysteria":
			// Handle auth_str -> auth-str
			if IsPresent(transformed, "auth_str") && !IsPresent(transformed, "auth-str") {
				transformed["auth-str"] = GetString(transformed, "auth_str")
			}

			// Handle alpn
			if IsPresent(transformed, "alpn") {
				if alpn, ok := transformed["alpn"].(string); ok {
					transformed["alpn"] = []string{alpn}
				}
			}

			// Handle tfo -> fast-open
			if IsPresent(transformed, "tfo") && !IsPresent(transformed, "fast-open") {
				transformed["fast-open"] = GetBool(transformed, "tfo")
			}

		case "wireguard":
			// keepalive / preshared-key 两种写法互为别名,只在非零 / 非空时输出(见 normalizeWireGuardOptionalFields)
			normalizeWireGuardOptionalFields(transformed)

			// allowed-ips: 确保是数组类型
			if IsPresent(transformed, "allowed-ips") {
				allowedIPs := transformed["allowed-ips"]
				switch v := allowedIPs.(type) {
				case string:
					// 如果是字符串，尝试解析为数组
					if v != "" {
						// 尝试 JSON 解析
						var arr []string
						if err := json.Unmarshal([]byte(v), &arr); err == nil {
							transformed["allowed-ips"] = arr
						} else {
							// 如果 JSON 解析失败，按逗号分割
							parts := strings.Split(v, ",")
							arr := make([]string, 0, len(parts))
							for _, part := range parts {
								if trimmed := strings.TrimSpace(part); trimmed != "" {
									arr = append(arr, trimmed)
								}
							}
							if len(arr) > 0 {
								transformed["allowed-ips"] = arr
							}
						}
					}
				case []interface{}:
					// 已经是数组，保持不变
				case []string:
					// 已经是字符串数组，保持不变
				}
			}

		case "snell":
			// 版本写成字符串的("6")统一成数字;没写按 v1。v3 以下没有 UDP,v6 以下没有 mode(上游 e043346d)
			version := 1
			if raw, ok := transformed["version"]; ok && raw != nil {
				if n, ok := snellVersion(raw); ok {
					transformed["version"] = n
					version = n
				} else {
					version = GetInt(transformed, "version")
				}
			}
			if version < 3 {
				delete(transformed, "udp")
			}
			if version < 6 {
				delete(transformed, "mode")
			}

		case "vless":
			// Handle sni -> servername
			if IsPresent(transformed, "sni") {
				transformed["servername"] = GetString(transformed, "sni")
				delete(transformed, "sni")
			}

		case "ss":
			// Handle shadow-tls plugin
			if IsPresent(transformed, "shadow-tls-password") && !IsPresent(transformed, "plugin") {
				transformed["plugin"] = "shadow-tls"
				pluginOpts := make(map[string]interface{})
				pluginOpts["host"] = GetString(transformed, "shadow-tls-sni")
				pluginOpts["password"] = GetString(transformed, "shadow-tls-password")
				pluginOpts["version"] = GetInt(transformed, "shadow-tls-version")
				transformed["plugin-opts"] = pluginOpts

				delete(transformed, "shadow-tls-password")
				delete(transformed, "shadow-tls-sni")
				delete(transformed, "shadow-tls-version")
			}
		}

		// Handle HTTP network options
		network := GetString(transformed, "network")
		if (proxyType == "vmess" || proxyType == "vless") && network == "http" {
			if httpOpts := GetMap(transformed, "http-opts"); httpOpts != nil {
				// Ensure path is array
				if IsPresent(httpOpts, "path") {
					if path, ok := httpOpts["path"].(string); ok {
						httpOpts["path"] = []string{path}
					}
				}

				// Ensure headers.Host is array
				if headers := GetMap(httpOpts, "headers"); headers != nil {
					if IsPresent(headers, "Host") {
						if host, ok := headers["Host"].(string); ok {
							headers["Host"] = []string{host}
						}
					}
				}
			}
		}

		// Handle H2 network options
		if (proxyType == "vmess" || proxyType == "vless") && network == "h2" {
			if h2Opts := GetMap(transformed, "h2-opts"); h2Opts != nil {
				// Ensure path is string (take first element if array)
				if IsPresent(h2Opts, "path") {
					if pathSlice, ok := h2Opts["path"].([]interface{}); ok && len(pathSlice) > 0 {
						h2Opts["path"] = pathSlice[0]
					}
				}

				// Ensure host is array
				if headers := GetMap(h2Opts, "headers"); headers != nil {
					if IsPresent(headers, "Host") {
						if host, ok := headers["Host"].(string); ok {
							headers["host"] = []string{host}
						}
					}
				}
			}
		}

		// Handle WebSocket early data
		if network == "ws" {
			wsOpts := GetMap(transformed, "ws-opts")
			if wsOpts == nil {
				wsOpts = make(map[string]interface{})
				transformed["ws-opts"] = wsOpts
			}

			path := GetString(wsOpts, "path")
			if GetBool(wsOpts, "v2ray-http-upgrade") {
				// HTTPUpgrade:path 里的 ?ed= 换成 v2ray-http-upgrade-fast-open,ws 的早数据字段
				// (max-early-data / early-data-header-name)mihomo 的 HTTPUpgrade 不用,删掉;
				// 内部字段 _v2ray-http-upgrade-ed 对外输出时删掉(上游 normalizeWebSocketEarlyDataPath /
				// deleteHttpUpgradeEarlyDataMetadata)。复制一份再改,不动调用方的节点。
				cp := make(map[string]interface{}, len(wsOpts))
				for k, v := range wsOpts {
					cp[k] = v
				}
				wsOpts = cp
				transformed["ws-opts"] = wsOpts
				if path == "" {
					wsOpts["path"] = "/"
				}
				normalizeWsEarlyDataPath(wsOpts)
				if outputType != "internal" {
					delete(wsOpts, "_v2ray-http-upgrade-ed")
				}
			} else if path != "" {
				// Extract early data from path
				re := regexp.MustCompile(`^(.*?)(?:\?ed=(\d+))?$`)
				matches := re.FindStringSubmatch(path)
				if len(matches) > 0 {
					wsOpts["path"] = matches[1]
					if len(matches) > 2 && matches[2] != "" {
						wsOpts["early-data-header-name"] = "Sec-WebSocket-Protocol"
						ed, _ := strconv.Atoi(matches[2])
						wsOpts["max-early-data"] = ed
					}
				}
			} else {
				wsOpts["path"] = "/"
			}
		}

		// Handle plugin-opts TLS
		if pluginOpts := GetMap(transformed, "plugin-opts"); pluginOpts != nil {
			if GetBool(pluginOpts, "tls") && IsPresent(transformed, "skip-cert-verify") {
				pluginOpts["skip-cert-verify"] = GetBool(transformed, "skip-cert-verify")
			}
		}

		// Delete tls for certain proxy types
		// 这些协议 TLS 是内建的,不该再往外写 tls 字段。上游陆续补进了
		// trusttunnel / masque / shadowquic(b63f6084 等),我们这边缺了会多输出一个
		// mihomo 不认的字段。
		deleteTLSTypes := map[string]bool{
			"trojan": true, "tuic": true, "hysteria": true,
			"hysteria2": true, "juicity": true, "anytls": true,
			"naive": true, "trusttunnel": true, "masque": true,
			"shadowquic": true, "xwan": true,
		}
		// Trojan gRPC h2c 保留 tls: false(带 include-unsupported-proxy 输出时才会走到这里)
		if deleteTLSTypes[proxyType] && !isTrojanGrpcH2c(transformed) {
			delete(transformed, "tls")
		}

		// Handle tls-fingerprint -> fingerprint
		if IsPresent(transformed, "tls-fingerprint") {
			transformed["fingerprint"] = GetString(transformed, "tls-fingerprint")
		}
		delete(transformed, "tls-fingerprint")

		// Handle underlying-proxy -> dialer-proxy
		if IsPresent(transformed, "underlying-proxy") {
			transformed["dialer-proxy"] = GetString(transformed, "underlying-proxy")
		}
		delete(transformed, "underlying-proxy")

		// Remove invalid tls field
		if IsPresent(transformed, "tls") {
			if _, ok := transformed["tls"].(bool); !ok {
				delete(transformed, "tls")
			}
		}

		// Clean up fields
		p.helper.RemoveProxyFields(transformed,
			"subName", "collectionName", "id", "resolved", "no-resolve")

		// Remove null and underscore-prefixed fields for non-internal output
		if outputType != "internal" {
			for key := range transformed {
				if transformed[key] == nil || strings.HasPrefix(key, "_") {
					delete(transformed, key)
				}
			}
		}

		// Clean up grpc options
		if network == "grpc" {
			if grpcOpts := GetMap(transformed, "grpc-opts"); grpcOpts != nil {
				delete(grpcOpts, "_grpc-type")
				delete(grpcOpts, "_grpc-authority")
			}
		}

		// Handle IP version mapping
		if IsPresent(transformed, "ip-version") {
			ipVersion := GetString(transformed, "ip-version")
			if mapped, ok := ipVersionMapping[ipVersion]; ok {
				transformed["ip-version"] = mapped
			}
		}

		result = append(result, transformed)
	}

	// Return based on output type
	if outputType == "internal" {
		return result, nil
	}

	// Generate YAML string
	var sb strings.Builder
	sb.WriteString("proxies:\n")
	for _, proxy := range result {
		jsonBytes, err := json.Marshal(proxy)
		if err != nil {
			continue
		}
		sb.WriteString("  - ")
		sb.Write(jsonBytes)
		sb.WriteString("\n")
	}

	return sb.String(), nil
}

// isTrojanGrpcH2c Trojan + gRPC 且明确写了 tls: false(不是 REALITY):明文 h2c,Loon 的 over-tls=false 写法。
// mihomo / Clash 的 Trojan 没有不加密的写法;sing-box 可以不开 TLS(上游 08b272c5 isTrojanGrpcH2c)。
func isTrojanGrpcH2c(proxy Proxy) bool {
	if GetString(proxy, "type") != "trojan" || GetString(proxy, "network") != "grpc" {
		return false
	}
	tls, ok := proxy["tls"].(bool)
	return ok && !tls && !IsPresent(proxy, "reality-opts")
}

// supportsMihomoSnell mihomo 能不能用这个 Snell 节点(上游 e043346d supportsMihomoSnell):
//   - version 没写按 v1,写了必须是 0–6 的整数
//   - psk 必须有(字符串或数字)
//   - obfs-opts.mode 只能是 shadow-tls / restls / jls;v6 以下另有 http / tls(v6 不支持这两种混淆)
//   - v6 的 psk 要 12–255 个 UTF-8 字节,mode 只能是 default / unshaped / unsafe-raw
func supportsMihomoSnell(proxy Proxy) bool {
	isV6 := false
	if raw, ok := proxy["version"]; ok && raw != nil {
		n, ok := snellVersion(raw)
		if !ok || n < 0 || n > 6 {
			return false
		}
		isV6 = n == 6
	}

	switch proxy["psk"].(type) {
	case string, int, int64, uint64, float64:
	default:
		return false
	}

	obfsMode := ""
	if raw, ok := proxy["obfs-opts"]; ok && raw != nil {
		obfs := xhttpAnyMap(raw)
		if obfs == nil {
			return false
		}
		obfsMode = GetAnyString(obfs, "mode")
	}
	switch obfsMode {
	case "", "shadow-tls", "restls", "jls":
	case "http", "tls":
		if isV6 {
			return false
		}
	default:
		return false
	}

	if isV6 {
		if n := len(GetAnyString(proxy, "psk")); n < 12 || n > 255 {
			return false
		}
		if raw, ok := proxy["mode"]; ok && raw != nil {
			mode, isString := raw.(string)
			if !isString {
				return false
			}
			switch mode {
			case "", "default", "unshaped", "unsafe-raw":
			default:
				return false
			}
		}
	}
	return true
}

// snellVersion Snell 的 version:整数,或整数写成的字符串 / 浮点数。
func snellVersion(v interface{}) (int, bool) {
	switch t := v.(type) {
	case int:
		return t, true
	case int64:
		return int(t), true
	case uint64:
		return int(t), true
	case float64:
		if t == float64(int(t)) {
			return int(t), true
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return n, true
		}
	}
	return 0, false
}
