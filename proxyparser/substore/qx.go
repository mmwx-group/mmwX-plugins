package substore

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const targetPlatformQX = "QX"

// QXProducer implements QuantumultX format converter
type QXProducer struct {
	producerType string
	helper       *ProxyHelper
}

// NewQXProducer creates a new QuantumultX producer
func NewQXProducer() *QXProducer {
	return &QXProducer{
		producerType: "qx",
		helper:       NewProxyHelper(),
	}
}

// GetType returns the producer type
func (p *QXProducer) GetType() string {
	return p.producerType
}

// Produce converts proxies to QuantumultX format
func (p *QXProducer) Produce(proxies []Proxy, outputType string, opts *ProduceOptions) (interface{}, error) {
	if opts == nil {
		opts = &ProduceOptions{}
	}

	if outputType == "internal" {
		return proxies, nil
	}

	var result []string
	for _, proxy := range proxies {
		line, err := p.produceOne(proxy, outputType, opts)
		if err != nil {
			if !opts.IncludeUnsupportedProxy {
				continue
			}
		}
		if line != "" {
			result = append(result, line)
		}
	}

	return strings.Join(result, "\n") + "\n", nil
}

// produceOne converts a single proxy to QuantumultX format
func (p *QXProducer) produceOne(proxy Proxy, _ string, _ *ProduceOptions) (string, error) {
	// Check for unsupported ws network with v2ray-http-upgrade
	if GetString(proxy, "network") == "ws" {
		if wsOpts := GetMap(proxy, "ws-opts"); wsOpts != nil {
			if GetBool(wsOpts, "v2ray-http-upgrade") {
				return "", fmt.Errorf("platform %s does not support network %s with http upgrade", targetPlatformQX, "ws")
			}
		}
	}

	proxyType := p.helper.GetProxyType(proxy)

	var result string
	var err error

	switch proxyType {
	case "ss":
		result, err = p.shadowsocks(proxy)
	case "ssr":
		result, err = p.shadowsocksr(proxy)
	case "trojan":
		result, err = p.trojan(proxy)
	case "vmess":
		result, err = p.vmess(proxy)
	case "http":
		result, err = p.http(proxy)
	case "socks5":
		result, err = p.socks5(proxy)
	case "vless":
		result, err = p.vless(proxy)
	case "anytls":
		result, err = p.anytls(proxy)
	case "hysteria2":
		result, err = p.hysteria2(proxy)
	case "mieru":
		result, err = p.mieru(proxy)
	default:
		return "", fmt.Errorf("platform %s does not support proxy type: %s", targetPlatformQX, proxyType)
	}

	if err != nil {
		return "", err
	}

	// Handle flow validation (after producing the base result)
	if IsPresent(proxy, "flow") {
		flow := GetString(proxy, "flow")
		if flow != "" && flow != "xtls-rprx-vision" {
			return "", fmt.Errorf("platform %s does not support flow %s", targetPlatformQX, flow)
		}
	}

	// Handle reality-opts (append to result)
	if realityOpts := GetMap(proxy, "reality-opts"); realityOpts != nil {
		if publicKey := GetString(realityOpts, "public-key"); publicKey != "" {
			result = fmt.Sprintf("%s,reality-base64-pubkey=%s", result, publicKey)
		}
		if shortID := GetAnyString(realityOpts, "short-id"); shortID != "" {
			result = fmt.Sprintf("%s,reality-hex-shortid=%s", result, shortID)
		}
	}

	return result, nil
}

func (p *QXProducer) shadowsocks(proxy Proxy) (string, error) {
	result := NewResult(proxy)

	cipher := GetString(proxy, "cipher")
	if cipher == "" {
		cipher = "none"
	}

	// Validate cipher
	supportedCiphers := map[string]bool{
		"none": true, "rc4-md5": true, "rc4-md5-6": true,
		"aes-128-cfb": true, "aes-192-cfb": true, "aes-256-cfb": true,
		"aes-128-ctr": true, "aes-192-ctr": true, "aes-256-ctr": true,
		"bf-cfb": true, "cast5-cfb": true, "des-cfb": true, "rc2-cfb": true,
		"salsa20": true, "chacha20": true, "chacha20-ietf": true,
		"aes-128-gcm": true, "aes-192-gcm": true, "aes-256-gcm": true,
		"chacha20-ietf-poly1305": true, "xchacha20-ietf-poly1305": true,
		"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true,
	}

	if !supportedCiphers[cipher] {
		return "", fmt.Errorf("cipher %s is not supported", cipher)
	}

	result.Append(fmt.Sprintf("shadowsocks=%s:%d", GetString(proxy, "server"), GetInt(proxy, "port")))
	result.Append(fmt.Sprintf(",method=%s", cipher))
	result.Append(fmt.Sprintf(",password=%s", GetString(proxy, "password")))

	// obfs
	if p.needTLS(proxy) {
		proxy["tls"] = true
	}
	if IsPresent(proxy, "plugin") {
		plugin := GetString(proxy, "plugin")
		switch plugin {
		case "obfs":
			pluginOpts := GetMap(proxy, "plugin-opts")
			if pluginOpts != nil {
				result.Append(fmt.Sprintf(",obfs=%s", GetString(pluginOpts, "mode")))
			}
		case "v2ray-plugin":
			pluginOpts := GetMap(proxy, "plugin-opts")
			if pluginOpts != nil && GetString(pluginOpts, "mode") == "websocket" {
				if GetBool(pluginOpts, "tls") {
					result.Append(",obfs=wss")
				} else {
					result.Append(",obfs=ws")
				}
			}
		default:
			return "", fmt.Errorf("plugin is not supported")
		}

		pluginOpts := GetMap(proxy, "plugin-opts")
		if pluginOpts != nil {
			if host := GetString(pluginOpts, "host"); host != "" {
				result.Append(fmt.Sprintf(",obfs-host=%s", host))
			}
			if path := GetString(pluginOpts, "path"); path != "" {
				result.Append(fmt.Sprintf(",obfs-uri=%s", path))
			}
		}
	}

	if p.needTLS(proxy) {
		p.appendTLSOptions(result, proxy)
	}

	// tfo
	if IsPresent(proxy, "tfo") {
		result.Append(fmt.Sprintf(",fast-open=%v", GetBool(proxy, "tfo")))
	}

	// udp
	if IsPresent(proxy, "udp") {
		result.Append(fmt.Sprintf(",udp-relay=%v", GetBool(proxy, "udp")))
	}

	// udp over tcp
	if GetBool(proxy, "_ssr_python_uot") {
		result.Append(",udp-over-tcp=true")
	} else if GetBool(proxy, "udp-over-tcp") {
		version := GetInt(proxy, "udp-over-tcp-version")
		if version == 0 || version == 1 {
			result.Append(",udp-over-tcp=sp.v1")
		} else if version == 2 {
			result.Append(",udp-over-tcp=sp.v2")
		}
	}

	// server_check_url
	if testURL := GetString(proxy, "test-url"); testURL != "" {
		result.Append(fmt.Sprintf(",server_check_url=%s", testURL))
	}

	// tag
	result.Append(fmt.Sprintf(",tag=%s", GetString(proxy, "name")))

	return result.String(), nil
}

func (p *QXProducer) shadowsocksr(proxy Proxy) (string, error) {
	result := NewResult(proxy)

	result.Append(fmt.Sprintf("shadowsocks=%s:%d", GetString(proxy, "server"), GetInt(proxy, "port")))
	result.Append(fmt.Sprintf(",method=%s", GetString(proxy, "cipher")))
	result.Append(fmt.Sprintf(",password=%s", GetString(proxy, "password")))

	// ssr protocol
	result.Append(fmt.Sprintf(",ssr-protocol=%s", GetString(proxy, "protocol")))
	if protocolParam := GetString(proxy, "protocol-param"); protocolParam != "" {
		result.Append(fmt.Sprintf(",ssr-protocol-param=%s", protocolParam))
	}

	// obfs
	if obfs := GetString(proxy, "obfs"); obfs != "" {
		result.Append(fmt.Sprintf(",obfs=%s", obfs))
	}
	if obfsParam := GetString(proxy, "obfs-param"); obfsParam != "" {
		result.Append(fmt.Sprintf(",obfs-host=%s", obfsParam))
	}

	// tfo
	if IsPresent(proxy, "tfo") {
		result.Append(fmt.Sprintf(",fast-open=%v", GetBool(proxy, "tfo")))
	}

	// udp
	if IsPresent(proxy, "udp") {
		result.Append(fmt.Sprintf(",udp-relay=%v", GetBool(proxy, "udp")))
	}

	// server_check_url
	if testURL := GetString(proxy, "test-url"); testURL != "" {
		result.Append(fmt.Sprintf(",server_check_url=%s", testURL))
	}

	// tag
	result.Append(fmt.Sprintf(",tag=%s", GetString(proxy, "name")))

	return result.String(), nil
}

func (p *QXProducer) trojan(proxy Proxy) (string, error) {
	result := NewResult(proxy)

	result.Append(fmt.Sprintf("trojan=%s:%d", GetString(proxy, "server"), GetInt(proxy, "port")))
	result.Append(fmt.Sprintf(",password=%s", GetString(proxy, "password")))

	// obfs ws
	if IsPresent(proxy, "network") {
		network := GetString(proxy, "network")
		if network == "ws" {
			if p.needTLS(proxy) {
				result.Append(",obfs=wss")
			} else {
				result.Append(",obfs=ws")
			}

			wsOpts := GetMap(proxy, "ws-opts")
			if wsOpts != nil {
				if path := GetString(wsOpts, "path"); path != "" {
					result.Append(fmt.Sprintf(",obfs-uri=%s", path))
				}
				if headers := GetMap(wsOpts, "headers"); headers != nil {
					if host := GetString(headers, "Host"); host != "" {
						result.Append(fmt.Sprintf(",obfs-host=%s", host))
					}
				}
			}
		} else if network != "tcp" {
			return "", fmt.Errorf("network %s is unsupported", network)
		}
	}

	// over tls (when not using ws network)
	if GetString(proxy, "network") != "ws" && p.needTLS(proxy) {
		result.Append(",over-tls=true")
	}

	if p.needTLS(proxy) {
		p.appendTLSOptions(result, proxy)
	}

	// tfo
	if IsPresent(proxy, "tfo") {
		result.Append(fmt.Sprintf(",fast-open=%v", GetBool(proxy, "tfo")))
	}

	// udp
	if IsPresent(proxy, "udp") {
		result.Append(fmt.Sprintf(",udp-relay=%v", GetBool(proxy, "udp")))
	}

	// server_check_url
	if testURL := GetString(proxy, "test-url"); testURL != "" {
		result.Append(fmt.Sprintf(",server_check_url=%s", testURL))
	}

	// tag
	result.Append(fmt.Sprintf(",tag=%s", GetString(proxy, "name")))

	return result.String(), nil
}

func (p *QXProducer) vmess(proxy Proxy) (string, error) {
	result := NewResult(proxy)

	result.Append(fmt.Sprintf("vmess=%s:%d", GetString(proxy, "server"), GetInt(proxy, "port")))

	// cipher
	result.Append(fmt.Sprintf(",method=%s", qxFormatVmessMethod(GetString(proxy, "cipher"))))

	result.Append(fmt.Sprintf(",password=%s", GetString(proxy, "uuid")))

	// obfs
	if p.needTLS(proxy) {
		proxy["tls"] = true
	}
	if IsPresent(proxy, "network") {
		network := GetString(proxy, "network")
		switch network {
		case "ws":
			if GetBool(proxy, "tls") {
				result.Append(",obfs=wss")
			} else {
				result.Append(",obfs=ws")
			}
		case "http":
			result.Append(",obfs=http")
		case "tcp":
			// tcp network is supported, no obfs needed unless tls
		default:
			return "", fmt.Errorf("network %s is unsupported", network)
		}

		// Get transport options
		networkOpts := GetMap(proxy, network+"-opts")
		if networkOpts != nil {
			transportPath := networkOpts["path"]
			path := p.getFirstStringValue(transportPath)
			if path != "" {
				result.Append(fmt.Sprintf(",obfs-uri=%s", path))
			}

			if headers := GetMap(networkOpts, "headers"); headers != nil {
				transportHost := headers["Host"]
				host := p.getFirstStringValue(transportHost)
				if host != "" {
					result.Append(fmt.Sprintf(",obfs-host=%s", host))
				}
			}
		}
	} else {
		// over-tls (when no network specified)
		if GetBool(proxy, "tls") {
			result.Append(",obfs=over-tls")
		}
	}

	if p.needTLS(proxy) {
		p.appendTLSOptions(result, proxy)
	}

	// AEAD
	if IsPresent(proxy, "aead") {
		result.Append(fmt.Sprintf(",aead=%v", GetBool(proxy, "aead")))
	} else {
		result.Append(fmt.Sprintf(",aead=%v", GetInt(proxy, "alterId") == 0))
	}

	// tfo
	if IsPresent(proxy, "tfo") {
		result.Append(fmt.Sprintf(",fast-open=%v", GetBool(proxy, "tfo")))
	}

	// udp
	if IsPresent(proxy, "udp") {
		result.Append(fmt.Sprintf(",udp-relay=%v", GetBool(proxy, "udp")))
	}

	// server_check_url
	if testURL := GetString(proxy, "test-url"); testURL != "" {
		result.Append(fmt.Sprintf(",server_check_url=%s", testURL))
	}

	// tag
	result.Append(fmt.Sprintf(",tag=%s", GetString(proxy, "name")))

	return result.String(), nil
}

func (p *QXProducer) vless(proxy Proxy) (string, error) {
	// Check encryption
	if encryption := GetString(proxy, "encryption"); encryption != "" && encryption != "none" {
		return "", fmt.Errorf("VLESS encryption is not supported")
	}

	result := NewResult(proxy)

	result.Append(fmt.Sprintf("vless=%s:%d", GetString(proxy, "server"), GetInt(proxy, "port")))

	// The method field for vless should be none
	result.Append(",method=none")

	result.Append(fmt.Sprintf(",password=%s", GetString(proxy, "uuid")))

	// obfs
	if p.needTLS(proxy) {
		proxy["tls"] = true
	}
	if IsPresent(proxy, "network") {
		network := GetString(proxy, "network")
		switch network {
		case "ws":
			if GetBool(proxy, "tls") {
				result.Append(",obfs=wss")
			} else {
				result.Append(",obfs=ws")
			}
		case "http":
			result.Append(",obfs=http")
		case "tcp":
			if GetBool(proxy, "tls") {
				result.Append(",obfs=over-tls")
			}
		default:
			return "", fmt.Errorf("network %s is unsupported", network)
		}

		// Get transport options
		networkOpts := GetMap(proxy, network+"-opts")
		if networkOpts != nil {
			transportPath := networkOpts["path"]
			path := p.getFirstStringValue(transportPath)
			if path != "" {
				result.Append(fmt.Sprintf(",obfs-uri=%s", path))
			}

			if headers := GetMap(networkOpts, "headers"); headers != nil {
				transportHost := headers["Host"]
				host := p.getFirstStringValue(transportHost)
				if host != "" {
					result.Append(fmt.Sprintf(",obfs-host=%s", host))
				}
			}
		}
	} else {
		// over-tls (when no network specified)
		if GetBool(proxy, "tls") {
			result.Append(",obfs=over-tls")
		}
	}

	if p.needTLS(proxy) {
		p.appendTLSOptions(result, proxy)
	}

	// vless-flow
	if flow := GetString(proxy, "flow"); flow != "" {
		result.Append(fmt.Sprintf(",vless-flow=%s", flow))
	}

	// tfo
	if IsPresent(proxy, "tfo") {
		result.Append(fmt.Sprintf(",fast-open=%v", GetBool(proxy, "tfo")))
	}

	// udp
	if IsPresent(proxy, "udp") {
		result.Append(fmt.Sprintf(",udp-relay=%v", GetBool(proxy, "udp")))
	}

	// server_check_url
	if testURL := GetString(proxy, "test-url"); testURL != "" {
		result.Append(fmt.Sprintf(",server_check_url=%s", testURL))
	}

	// tag
	result.Append(fmt.Sprintf(",tag=%s", GetString(proxy, "name")))

	return result.String(), nil
}

func (p *QXProducer) http(proxy Proxy) (string, error) {
	result := NewResult(proxy)

	result.Append(fmt.Sprintf("http=%s:%d", GetString(proxy, "server"), GetInt(proxy, "port")))

	if username := GetString(proxy, "username"); username != "" {
		result.Append(fmt.Sprintf(",username=%s", username))
	}
	if password := GetString(proxy, "password"); password != "" {
		result.Append(fmt.Sprintf(",password=%s", password))
	}

	// tls
	if p.needTLS(proxy) {
		proxy["tls"] = true
	}
	if IsPresent(proxy, "tls") {
		result.Append(fmt.Sprintf(",over-tls=%v", GetBool(proxy, "tls")))
	}

	if p.needTLS(proxy) {
		p.appendTLSOptions(result, proxy)
	}

	// tfo
	if IsPresent(proxy, "tfo") {
		result.Append(fmt.Sprintf(",fast-open=%v", GetBool(proxy, "tfo")))
	}

	// udp
	if IsPresent(proxy, "udp") {
		result.Append(fmt.Sprintf(",udp-relay=%v", GetBool(proxy, "udp")))
	}

	// server_check_url
	if testURL := GetString(proxy, "test-url"); testURL != "" {
		result.Append(fmt.Sprintf(",server_check_url=%s", testURL))
	}

	// tag
	result.Append(fmt.Sprintf(",tag=%s", GetString(proxy, "name")))

	return result.String(), nil
}

func (p *QXProducer) socks5(proxy Proxy) (string, error) {
	result := NewResult(proxy)

	result.Append(fmt.Sprintf("socks5=%s:%d", GetString(proxy, "server"), GetInt(proxy, "port")))

	if username := GetString(proxy, "username"); username != "" {
		result.Append(fmt.Sprintf(",username=%s", username))
	}
	if password := GetString(proxy, "password"); password != "" {
		result.Append(fmt.Sprintf(",password=%s", password))
	}

	// tls
	if p.needTLS(proxy) {
		proxy["tls"] = true
	}
	if IsPresent(proxy, "tls") {
		result.Append(fmt.Sprintf(",over-tls=%v", GetBool(proxy, "tls")))
	}

	if p.needTLS(proxy) {
		p.appendTLSOptions(result, proxy)
	}

	// tfo
	if IsPresent(proxy, "tfo") {
		result.Append(fmt.Sprintf(",fast-open=%v", GetBool(proxy, "tfo")))
	}

	// udp
	if IsPresent(proxy, "udp") {
		result.Append(fmt.Sprintf(",udp-relay=%v", GetBool(proxy, "udp")))
	}

	// server_check_url
	if testURL := GetString(proxy, "test-url"); testURL != "" {
		result.Append(fmt.Sprintf(",server_check_url=%s", testURL))
	}

	// tag
	result.Append(fmt.Sprintf(",tag=%s", GetString(proxy, "name")))

	return result.String(), nil
}

// anytls 节点转 QuantumultX 格式（对齐 Sub-Store：anytls 仅支持 TCP，强制 over-tls）
func (p *QXProducer) anytls(proxy Proxy) (string, error) {
	if network := GetString(proxy, "network"); network != "" && network != "tcp" {
		return "", fmt.Errorf("platform %s does not support anytls with network %s", targetPlatformQX, network)
	}

	result := NewResult(proxy)
	result.Append(fmt.Sprintf("anytls=%s:%d", GetString(proxy, "server"), GetInt(proxy, "port")))
	result.Append(fmt.Sprintf(",password=%s", GetString(proxy, "password")))

	// anytls 强制 over-tls
	result.Append(",over-tls=true")
	p.appendTLSOptions(result, proxy)

	// tfo
	if IsPresent(proxy, "tfo") {
		result.Append(fmt.Sprintf(",fast-open=%v", GetBool(proxy, "tfo")))
	}
	// udp
	if IsPresent(proxy, "udp") {
		result.Append(fmt.Sprintf(",udp-relay=%v", GetBool(proxy, "udp")))
	}
	// server_check_url
	if testURL := GetString(proxy, "test-url"); testURL != "" {
		result.Append(fmt.Sprintf(",server_check_url=%s", testURL))
	}
	// tag
	result.Append(fmt.Sprintf(",tag=%s", GetString(proxy, "name")))

	return result.String(), nil
}

// hysteria2 节点转 QuantumultX 格式(QX 1.9.0 起支持;对齐上游 Sub-Store 5c02ffc7 / 12968bf6):
// 混淆只认 salamander / gecko,混淆密码至少 4 字节,gecko 必须带密码;跳端口 ports 的分号换成逗号,
// 间隔只在 5–3600 秒的整数时输出;download-bandwidth 取 down 开头的数字。
func (p *QXProducer) hysteria2(proxy Proxy) (string, error) {
	obfs := strings.TrimSpace(GetString(proxy, "obfs"))
	if obfs == "" {
		obfs = "salamander"
	}
	if obfs != "salamander" && obfs != "gecko" {
		return "", fmt.Errorf("platform %s Hysteria 2 only supports Salamander and Gecko obfuscation", targetPlatformQX)
	}

	result := NewResult(proxy)
	result.Append(fmt.Sprintf("hysteria2=%s:%d", GetString(proxy, "server"), GetInt(proxy, "port")))
	if IsPresent(proxy, "password") {
		result.Append(fmt.Sprintf(",password=%s", GetAnyString(proxy, "password")))
	}
	if ports := strings.TrimSpace(GetAnyString(proxy, "ports")); ports != "" {
		result.Append(fmt.Sprintf(",port-hopping=%s", strings.ReplaceAll(ports, ";", ",")))
	}
	if interval, err := strconv.Atoi(strings.TrimSpace(GetAnyString(proxy, "hop-interval"))); err == nil && interval >= 5 && interval <= 3600 {
		result.Append(fmt.Sprintf(",port-hopping-interval=%d", interval))
	}
	if IsPresent(proxy, "obfs-password") {
		obfsPassword := GetAnyString(proxy, "obfs-password")
		if len(obfsPassword) < 4 {
			return "", fmt.Errorf("platform %s Hysteria 2 %s-password must be at least 4 bytes", targetPlatformQX, obfs)
		}
		result.Append(fmt.Sprintf(",%s-password=%s", obfs, obfsPassword))
	} else if obfs == "gecko" {
		return "", fmt.Errorf("platform %s Hysteria 2 Gecko obfuscation requires gecko-password", targetPlatformQX)
	}
	if sni := GetSNI(proxy); sni != "" {
		result.Append(fmt.Sprintf(",tls-host=%s", sni))
	}
	if val := GetString(proxy, "tls-pubkey-sha256"); val != "" {
		result.Append(fmt.Sprintf(",tls-pubkey-sha256=%s", val))
	}
	if val := GetString(proxy, "tls-alpn"); val != "" {
		result.Append(fmt.Sprintf(",tls-alpn=%s", val))
	} else if val := qxEncodeAlpn(proxy["alpn"]); val != "" {
		result.Append(fmt.Sprintf(",tls-alpn=%s", val))
	}
	if IsPresent(proxy, "tls-no-session-ticket") {
		result.Append(fmt.Sprintf(",tls-no-session-ticket=%v", GetBool(proxy, "tls-no-session-ticket")))
	}
	if IsPresent(proxy, "tls-no-session-reuse") {
		result.Append(fmt.Sprintf(",tls-no-session-reuse=%v", GetBool(proxy, "tls-no-session-reuse")))
	}
	if val := GetString(proxy, "tls-fingerprint"); val != "" {
		result.Append(fmt.Sprintf(",tls-cert-sha256=%s", val))
	}
	if IsPresent(proxy, "skip-cert-verify") {
		result.Append(fmt.Sprintf(",tls-verification=%v", !GetBool(proxy, "skip-cert-verify")))
	}
	if m := qxLeadingDigits.FindStringSubmatch(GetAnyString(proxy, "down")); m != nil {
		result.Append(fmt.Sprintf(",download-bandwidth=%s", m[1]))
	}
	if IsPresent(proxy, "udp") {
		result.Append(fmt.Sprintf(",udp-relay=%v", GetBool(proxy, "udp")))
	}
	if testURL := GetString(proxy, "test-url"); testURL != "" {
		result.Append(fmt.Sprintf(",server_check_url=%s", testURL))
	}
	result.Append(fmt.Sprintf(",tag=%s", GetString(proxy, "name")))
	return result.String(), nil
}

var qxLeadingDigits = regexp.MustCompile(`^\s*(\d+)`)

// mieru 节点转 QuantumultX 格式(QX 1.9.0 起支持;对齐上游 Sub-Store d4937294):TCP 之上可再套 TLS / REALITY,
// udp 为真时同时写 udp-over-tcp=true(UDP 走 TCP 隧道)。与上游不同的两处,和 Loon 那边一致:
//   - transport 为 UDP 的节点跳过(QX 的 mieru 只有 TCP 传输,照写会连不上);
//   - 端口范围节点妙妙屋X 下发前删掉了 port、只留 port-range,QX 只有单端口,取范围的第一个(服务端整个范围都在监听)。
func (p *QXProducer) mieru(proxy Proxy) (string, error) {
	if transport := strings.TrimSpace(GetAnyString(proxy, "transport")); transport != "" && !strings.EqualFold(transport, "TCP") {
		return "", fmt.Errorf("platform %s Mieru requires TCP transport", targetPlatformQX)
	}
	portText := strings.TrimSpace(GetAnyString(proxy, "port"))
	if !IsPresent(proxy, "port") {
		first, _, _ := strings.Cut(GetAnyString(proxy, "port-range"), ",")
		first, _, _ = strings.Cut(first, "-")
		portText = strings.TrimSpace(first)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("platform %s Mieru port must be an integer from 1 to 65535", targetPlatformQX)
	}

	result := NewResult(proxy)
	result.Append(fmt.Sprintf("mieru=%s:%d", GetString(proxy, "server"), port))
	if IsPresent(proxy, "username") {
		result.Append(fmt.Sprintf(",username=%s", GetAnyString(proxy, "username")))
	}
	if IsPresent(proxy, "password") {
		result.Append(fmt.Sprintf(",password=%s", GetAnyString(proxy, "password")))
	}
	if IsPresent(proxy, "tls") {
		result.Append(fmt.Sprintf(",over-tls=%v", GetBool(proxy, "tls")))
	}
	if p.needTLS(proxy) {
		p.appendTLSOptions(result, proxy)
	}
	if IsPresent(proxy, "tfo") {
		result.Append(fmt.Sprintf(",fast-open=%v", GetBool(proxy, "tfo")))
	}
	if IsPresent(proxy, "udp") {
		result.Append(fmt.Sprintf(",udp-relay=%v", GetBool(proxy, "udp")))
		if GetBool(proxy, "udp") {
			result.Append(",udp-over-tcp=true")
		}
	}
	if testURL := GetString(proxy, "test-url"); testURL != "" {
		result.Append(fmt.Sprintf(",server_check_url=%s", testURL))
	}
	result.Append(fmt.Sprintf(",tag=%s", GetString(proxy, "name")))
	return result.String(), nil
}

// needTLS checks if TLS is needed for the proxy
func (p *QXProducer) needTLS(proxy Proxy) bool {
	return GetBool(proxy, "tls")
}

// appendTLSOptions appends common TLS options to the result
func (p *QXProducer) appendTLSOptions(result *Result, proxy Proxy) {
	if val := GetString(proxy, "tls-pubkey-sha256"); val != "" {
		result.Append(fmt.Sprintf(",tls-pubkey-sha256=%s", val))
	}
	// tls-alpn:写了就原样用;否则把 alpn 编成 QX 的十六进制格式(每项「长度 + 内容」),上游 54481855
	if val := GetString(proxy, "tls-alpn"); val != "" {
		result.Append(fmt.Sprintf(",tls-alpn=%s", val))
	} else if val := qxEncodeAlpn(proxy["alpn"]); val != "" {
		result.Append(fmt.Sprintf(",tls-alpn=%s", val))
	}

	if IsPresent(proxy, "tls-no-session-ticket") {
		result.Append(fmt.Sprintf(",tls-no-session-ticket=%v", GetBool(proxy, "tls-no-session-ticket")))
	}
	if IsPresent(proxy, "tls-no-session-reuse") {
		result.Append(fmt.Sprintf(",tls-no-session-reuse=%v", GetBool(proxy, "tls-no-session-reuse")))
	}

	// tls fingerprint
	if val := GetString(proxy, "tls-fingerprint"); val != "" {
		result.Append(fmt.Sprintf(",tls-cert-sha256=%s", val))
	}

	// tls verification
	if IsPresent(proxy, "skip-cert-verify") {
		result.Append(fmt.Sprintf(",tls-verification=%v", !GetBool(proxy, "skip-cert-verify")))
	}

	// SNI - compatible with both SubStore's "sni" and miaomiaowu's "servername"
	if sni := GetSNI(proxy); sni != "" {
		result.Append(fmt.Sprintf(",tls-host=%s", sni))
	}
}

// getFirstStringValue extracts the first string value from a value that could be a string or array
func (p *QXProducer) getFirstStringValue(value any) string {
	if value == nil {
		return ""
	}
	switch v := value.(type) {
	case string:
		return v
	case []any:
		if len(v) > 0 {
			return fmt.Sprintf("%v", v[0])
		}
	case []string:
		if len(v) > 0 {
			return v[0]
		}
	}
	return ""
}


// qxVmessMethodValues 镜像 JS 的 VMESS_SECURITY_QX_METHOD_VALUES ——
// Quantumult X 的 vmess **只认这两个** method 值。
var qxVmessMethodValues = []string{"none", "chacha20-poly1305"}

// qxVmessSecurityAliases 镜像 JS 的 VMESS_SECURITY_ALIASES。
// clash 侧写 chacha20-ietf-poly1305,QX 写 chacha20-poly1305,同一个算法两种拼法。
var qxVmessSecurityAliases = map[string]string{
	"chacha20-ietf-poly1305": "chacha20-poly1305",
}

// qxFormatVmessMethod 镜像 JS 的 formatQXVmessMethod。
//
// 从前这里把 cipher 原样透出去,只把 auto / 空串换成 "chacha20-ietf-poly1305" ——
// 而那个值 QX 根本不认。于是 clash 侧最常见的两种配置(cipher: auto、aes-128-gcm)
// 产出的 server_local 行全是坏的,QX 解析不了整个节点,用户看到的就是「QX 模板不可用」。
//
// 回落到 chacha20-poly1305 是安全的:VMess 的 security 由**客户端**决定,
// 服务端按包头自适应,换一种客户端加密方式不需要服务端配合。
func qxFormatVmessMethod(security string) string {
	const fallback = "chacha20-poly1305"
	normalized := strings.ToLower(strings.TrimSpace(security))
	if normalized == "" {
		return fallback
	}
	if alias, ok := qxVmessSecurityAliases[normalized]; ok {
		normalized = alias
	}
	for _, v := range qxVmessMethodValues {
		if v == normalized {
			return normalized
		}
	}
	return fallback
}

// qxEncodeAlpn alpn(列表或逗号分隔)编成 QX 的 tls-alpn:每项一个字节的长度(两位十六进制)+ 内容的十六进制。
// 超过 255 字节的项没法表示,跳过。
func qxEncodeAlpn(v interface{}) string {
	var raw []string
	switch x := v.(type) {
	case []string:
		raw = x
	case []interface{}:
		for _, item := range x {
			raw = append(raw, fmt.Sprint(item))
		}
	case string:
		raw = strings.Split(x, ",")
	}
	var b strings.Builder
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" || len(item) > 255 {
			continue
		}
		b.WriteString(fmt.Sprintf("%02x%s", len(item), hex.EncodeToString([]byte(item))))
	}
	return b.String()
}
