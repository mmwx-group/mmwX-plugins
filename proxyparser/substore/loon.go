package substore

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// LoonProducer implements Loon format converter
type LoonProducer struct {
	producerType string
	helper       *ProxyHelper
}

var loonIPVersions = map[string]string{
	"dual":        "dual",
	"ipv4":        "v4-only",
	"ipv6":        "v6-only",
	"ipv4-prefer": "prefer-v4",
	"ipv6-prefer": "prefer-v6",
}

// NewLoonProducer creates a new Loon producer
func NewLoonProducer() *LoonProducer {
	return &LoonProducer{
		producerType: "loon",
		helper:       NewProxyHelper(),
	}
}

// GetType returns the producer type
func (p *LoonProducer) GetType() string {
	return p.producerType
}

// Produce converts proxies to Loon format
func (p *LoonProducer) Produce(proxies []Proxy, outputType string, opts *ProduceOptions) (interface{}, error) {
	if opts == nil {
		opts = &ProduceOptions{}
	}

	var result []string
	for _, proxy := range proxies {
		line, err := p.ProduceOne(proxy, outputType, opts)
		if err != nil {
			if !opts.IncludeUnsupportedProxy {
				continue
			}
		}
		if line != "" {
			result = append(result, line)
		}
	}

	if outputType == "internal" {
		return proxies, nil
	}

	output := ""
	for _, line := range result {
		output += line + "\n"
	}
	return output, nil
}

// ProduceOne converts a single proxy to Loon format
func (p *LoonProducer) ProduceOne(proxy Proxy, outputType string, opts *ProduceOptions) (string, error) {
	line, err := p.produceOne(proxy, outputType, opts)
	if err != nil {
		return "", err
	}
	// server-dns:解析节点服务器域名用的 DNS(上游 8c2a6956),所有协议通用,接在行尾
	if serverDNS := GetStringSlice(proxy, "server-dns"); len(serverDNS) > 0 {
		line += `,server-dns="` + strings.Join(serverDNS, ",") + `"`
	}
	return line, nil
}

func (p *LoonProducer) produceOne(proxy Proxy, outputType string, opts *ProduceOptions) (string, error) {
	// Check for unsupported ws network with v2ray-http-upgrade
	if GetString(proxy, "network") == "ws" {
		if wsOpts := GetMap(proxy, "ws-opts"); wsOpts != nil {
			if GetBool(wsOpts, "v2ray-http-upgrade") {
				return "", fmt.Errorf("platform Loon does not support network ws with http upgrade")
			}
		}
	}

	// Clean proxy name
	name := p.helper.GetProxyName(proxy)
	name = strings.ReplaceAll(name, "=", "")
	name = strings.ReplaceAll(name, ",", "")
	proxy["name"] = name

	proxyType := p.helper.GetProxyType(proxy)
	includeUnsupported := opts != nil && opts.IncludeUnsupportedProxy

	switch proxyType {
	case "ss":
		return p.shadowsocks(proxy)
	case "ssr":
		return p.shadowsocksr(proxy)
	case "snell":
		return p.snell(proxy)
	case "trojan":
		return p.trojan(proxy)
	case "vmess":
		return p.vmess(proxy, includeUnsupported)
	case "vless":
		return p.vless(proxy, includeUnsupported)
	case "http":
		return p.http(proxy)
	case "socks5":
		return p.socks5(proxy)
	case "wireguard":
		return p.wireguard(proxy)
	case "tailscale":
		return p.tailscale(proxy)
	case "hysteria2":
		return p.hysteria2(proxy)
	case "mieru":
		return p.mieru(proxy)
	case "anytls":
		if network := GetString(proxy, "network"); network != "" && network != "tcp" {
			return "", fmt.Errorf("platform Loon does not support proxy type anytls with network %s", network)
		}
		if GetMap(proxy, "reality-opts") != nil {
			return "", fmt.Errorf("platform Loon does not support proxy type anytls with REALITY")
		}
		return p.anytls(proxy)
	default:
		return "", fmt.Errorf("platform Loon does not support proxy type: %s", proxyType)
	}
}

func (p *LoonProducer) shadowsocks(proxy Proxy) (string, error) {
	result := NewResult(proxy)

	cipher := GetString(proxy, "cipher")
	supportedCiphers := []string{
		"rc4", "rc4-md5",
		"aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
		"aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
		"bf-cfb",
		"camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb",
		"salsa20", "chacha20", "chacha20-ietf",
		"aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
		"chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
	}

	found := false
	for _, c := range supportedCiphers {
		if c == cipher {
			found = true
			break
		}
	}
	if !found {
		return "", fmt.Errorf("cipher %s is not supported", cipher)
	}

	result.Append(fmt.Sprintf("%s=shadowsocks,%s,%d,%s,\"%s\"",
		GetString(proxy, "name"),
		GetString(proxy, "server"),
		GetInt(proxy, "port"),
		cipher,
		GetString(proxy, "password")))

	// obfs
	if IsPresent(proxy, "plugin") {
		plugin := GetString(proxy, "plugin")
		if plugin == "obfs" {
			pluginOpts := GetMap(proxy, "plugin-opts")
			if pluginOpts != nil {
				mode := GetString(pluginOpts, "mode")
				if mode != "" && strings.HasPrefix(cipher, "2022-") {
					return "", fmt.Errorf("%s %s is not supported", cipher, plugin)
				}
				result.Append(fmt.Sprintf(",obfs-name=%s", mode))
				if host := GetString(pluginOpts, "host"); host != "" {
					result.Append(fmt.Sprintf(",obfs-host=%s", host))
				}
				if path := GetString(pluginOpts, "path"); path != "" {
					result.Append(fmt.Sprintf(",obfs-uri=%s", path))
				}
			}
		} else if plugin != "shadow-tls" {
			return "", fmt.Errorf("plugin %s is not supported", plugin)
		}
	}

	// shadow-tls
	if err := p.appendShadowTLS(result, proxy); err != nil {
		return "", err
	}

	// tfo
	result.AppendIfPresent(",fast-open=%v", "tfo")

	// block-quic
	p.appendBlockQuic(result, proxy)

	// udp
	if GetBool(proxy, "udp") {
		result.Append(",udp=true")
	}

	// ip-version
	p.appendIPVersion(result, proxy)

	return result.String(), nil
}

func (p *LoonProducer) shadowsocksr(proxy Proxy) (string, error) {
	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=shadowsocksr,%s,%d,%s,\"%s\"",
		GetString(proxy, "name"),
		GetString(proxy, "server"),
		GetInt(proxy, "port"),
		GetString(proxy, "cipher"),
		GetString(proxy, "password")))

	// ssr protocol
	result.Append(fmt.Sprintf(",protocol=%s", GetString(proxy, "protocol")))
	result.AppendIfPresent(",protocol-param=%s", "protocol-param")

	// obfs
	result.AppendIfPresent(",obfs=%s", "obfs")
	result.AppendIfPresent(",obfs-param=%s", "obfs-param")

	// shadow-tls
	if err := p.appendShadowTLS(result, proxy); err != nil {
		return "", err
	}

	// tfo
	result.AppendIfPresent(",fast-open=%v", "tfo")

	// block-quic
	p.appendBlockQuic(result, proxy)

	// udp
	if GetBool(proxy, "udp") {
		result.Append(",udp=true")
	}

	// ip-version
	p.appendIPVersion(result, proxy)

	return result.String(), nil
}

func (p *LoonProducer) trojan(proxy Proxy) (string, error) {
	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=trojan,%s,%d,\"%s\"",
		GetString(proxy, "name"),
		GetString(proxy, "server"),
		GetInt(proxy, "port"),
		GetString(proxy, "password")))

	network := GetString(proxy, "network")
	if network == "tcp" {
		delete(proxy, "network")
	}

	isGrpc := network == "grpc"
	isXhttp := network == "xhttp"

	// transport
	if IsPresent(proxy, "network") {
		switch proxy["network"] {
		case "ws":
			result.Append(",transport=ws")
			result.AppendIfPresent(",path=%s", "ws-opts.path")
			result.AppendIfPresent(",host=%s", "ws-opts.headers.Host")
		case "grpc":
			if err := appendLoonGrpc(result, proxy); err != nil {
				return "", err
			}
		case "xhttp":
			if err := appendLoonXhttp(result, proxy); err != nil {
				return "", err
			}
		default:
			return "", fmt.Errorf("network %s is unsupported", GetString(proxy, "network"))
		}
	}

	// tls verification
	result.AppendIfPresent(",skip-cert-verify=%v", "skip-cert-verify")

	// SNI - compatible with both SubStore's "sni" and miaomiaowu's "servername"
	// gRPC / XHTTP 下 Loon 用 sni= 而不是 tls-name=(上游 92ea17c8 / 08b272c5)
	if sni := GetSNI(proxy); sni != "" {
		if isGrpc || isXhttp {
			result.Append(fmt.Sprintf(",sni=%s", sni))
		} else {
			result.Append(fmt.Sprintf(",tls-name=%s", sni))
		}
	}
	result.AppendIfPresent(",tls-cert-sha256=%s", "tls-fingerprint")
	result.AppendIfPresent(",tls-pubkey-sha256=%s", "tls-pubkey-sha256")

	// tfo
	result.AppendIfPresent(",fast-open=%v", "tfo")

	// block-quic
	p.appendBlockQuic(result, proxy)

	// udp
	if GetBool(proxy, "udp") {
		result.Append(",udp=true")
	}

	// tls-profile / alpn;gRPC / XHTTP 的 alpn 已在 transport 里写过(上游 08b272c5 / fbd4230c)
	appendLoonTLSProfile(result, proxy)
	if !isGrpc && !isXhttp {
		appendLoonAlpn(result, proxy)
	}

	// ip-version
	p.appendIPVersion(result, proxy)

	return result.String(), nil
}

func (p *LoonProducer) vmess(proxy Proxy, _ bool) (string, error) {
	isReality := IsPresent(proxy, "reality-opts")
	isGrpc := GetString(proxy, "network") == "grpc"
	isXhttp := GetString(proxy, "network") == "xhttp"

	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=vmess,%s,%d,%s,\"%s\"",
		GetString(proxy, "name"),
		GetString(proxy, "server"),
		GetInt(proxy, "port"),
		loonFormatVmessSecurity(GetString(proxy, "cipher")),
		GetString(proxy, "uuid")))

	network := GetString(proxy, "network")
	if network == "tcp" {
		delete(proxy, "network")
	}

	// transport
	if IsPresent(proxy, "network") {
		switch proxy["network"] {
		case "ws":
			result.Append(",transport=ws")
			result.AppendIfPresent(",path=%s", "ws-opts.path")
			result.AppendIfPresent(",host=%s", "ws-opts.headers.Host")
		case "http":
			result.Append(",transport=http")
			if httpOpts := GetMap(proxy, "http-opts"); httpOpts != nil {
				httpPath := ""
				if path := httpOpts["path"]; path != nil {
					if pathSlice, ok := path.([]interface{}); ok && len(pathSlice) > 0 {
						httpPath = fmt.Sprintf("%v", pathSlice[0])
					} else if pathStr, ok := path.(string); ok {
						httpPath = pathStr
					}
				}
				if httpPath != "" {
					result.Append(fmt.Sprintf(",path=%s", httpPath))
				}

				httpHost := ""
				if headers := GetMap(httpOpts, "headers"); headers != nil {
					if host := headers["Host"]; host != nil {
						if hostSlice, ok := host.([]interface{}); ok && len(hostSlice) > 0 {
							httpHost = fmt.Sprintf("%v", hostSlice[0])
						} else if hostStr, ok := host.(string); ok {
							httpHost = hostStr
						}
					}
				}
				if httpHost != "" {
					result.Append(fmt.Sprintf(",host=%s", httpHost))
				}
			}
		case "grpc":
			if err := appendLoonGrpc(result, proxy); err != nil {
				return "", err
			}
		case "xhttp":
			if err := appendLoonXhttp(result, proxy); err != nil {
				return "", err
			}
		default:
			return "", fmt.Errorf("network %s is unsupported", GetString(proxy, "network"))
		}
	} else {
		result.Append(",transport=tcp")
	}

	// tls;gRPC 的 over-tls 已在 transport 里写过
	if !isGrpc {
		result.AppendIfPresent(",over-tls=%v", "tls")
	}

	// tls verification
	result.AppendIfPresent(",skip-cert-verify=%v", "skip-cert-verify")

	if isReality {
		// SNI - compatible with both SubStore's "sni" and miaomiaowu's "servername"
		if sni := GetSNI(proxy); sni != "" {
			result.Append(fmt.Sprintf(",sni=%s", sni))
		}
		result.AppendIfPresent(",public-key=\"%s\"", "reality-opts.public-key")
		result.AppendIfPresent(",short-id=%s", "reality-opts.short-id")
	} else {
		// SNI - compatible with both SubStore's "sni" and miaomiaowu's "servername"
		// gRPC / XHTTP 下 Loon 用 sni= 而不是 tls-name=(上游 92ea17c8 / 08b272c5)
		if sni := GetSNI(proxy); sni != "" {
			if isGrpc || isXhttp {
				result.Append(fmt.Sprintf(",sni=%s", sni))
			} else {
				result.Append(fmt.Sprintf(",tls-name=%s", sni))
			}
		}
		result.AppendIfPresent(",tls-cert-sha256=%s", "tls-fingerprint")
		result.AppendIfPresent(",tls-pubkey-sha256=%s", "tls-pubkey-sha256")
	}

	// AEAD;Loon 的 VMess gRPC / XHTTP 只支持 AEAD(alterId 0)
	alterID := GetInt(proxy, "alterId")
	if IsPresent(proxy, "aead") {
		if GetBool(proxy, "aead") {
			alterID = 0
		} else {
			alterID = 1
		}
	}
	if isGrpc && alterID != 0 {
		return "", fmt.Errorf("VMess gRPC requires AEAD")
	}
	if isXhttp && alterID != 0 {
		return "", fmt.Errorf("VMess XHTTP requires AEAD")
	}
	result.Append(fmt.Sprintf(",alterId=%d", alterID))

	// tfo
	result.AppendIfPresent(",fast-open=%v", "tfo")

	// block-quic
	p.appendBlockQuic(result, proxy)

	// udp
	if GetBool(proxy, "udp") {
		result.Append(",udp=true")
	}

	// tls-profile / alpn 只在 TLS / REALITY 时输出;gRPC / XHTTP 的 alpn 已在 transport 里写过(上游 08b272c5 / fbd4230c)
	if GetBool(proxy, "tls") || IsPresent(proxy, "reality-opts") {
		appendLoonTLSProfile(result, proxy)
	}
	if !isGrpc && !isXhttp && (GetBool(proxy, "tls") || IsPresent(proxy, "reality-opts")) {
		appendLoonAlpn(result, proxy)
	}

	// ip-version

	p.appendIPVersion(result, proxy)

	return result.String(), nil
}

func (p *LoonProducer) vless(proxy Proxy, _ bool) (string, error) {
	// flow 为空串等于没写:解析 vless:// 链接时总会写 flow(链接里没有就是 ""),从前按「存在」判断,
	// 不带 flow 的普通 VLESS(ws / tls 等)在 Loon 订阅里整条被丢
	flow := GetString(proxy, "flow")
	isXtls := flow != ""
	network := GetString(proxy, "network")
	isGrpc := network == "grpc"
	isXhttp := network == "xhttp"
	isTcp := network == "" || network == "tcp"
	encryption := GetString(proxy, "encryption")
	encryptionEnabled := encryption != "" && encryption != "none"

	// REALITY 必须有非空的 public-key(上游 85948dcf)
	isReality := false
	if proxy["reality-opts"] != nil {
		if reality := GetMap(proxy, "reality-opts"); reality != nil {
			isReality = strings.TrimSpace(GetString(reality, "public-key")) != ""
		}
		if !isReality {
			return "", fmt.Errorf("Loon VLESS REALITY requires a non-blank public-key")
		}
	}
	tls := proxy["tls"]
	isSecure := isReality || tls == true || tls == "true"

	// flow 只认 Vision(含 xtls-rprx-vision-udp443);没开 VLESS Encryption 时 Vision 只能走 TCP + TLS / REALITY,
	// 开了 Encryption 则任何传输都行(上游 85948dcf)
	if isXtls && flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443" {
		return "", fmt.Errorf("VLESS flow(%s) is not supported", flow)
	}
	if isXtls && !encryptionEnabled && (!isTcp || !isSecure) {
		return "", fmt.Errorf("Loon VLESS Vision without encryption requires TCP with TLS or REALITY")
	}

	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=vless,%s,%d,\"%s\"",
		GetString(proxy, "name"),
		GetString(proxy, "server"),
		GetInt(proxy, "port"),
		GetString(proxy, "uuid")))

	if network == "tcp" {
		delete(proxy, "network")
	}

	// transport
	if IsPresent(proxy, "network") {
		switch proxy["network"] {
		case "ws":
			result.Append(",transport=ws")
			result.AppendIfPresent(",path=%s", "ws-opts.path")
			result.AppendIfPresent(",host=%s", "ws-opts.headers.Host")
		case "http":
			result.Append(",transport=http")
			if httpOpts := GetMap(proxy, "http-opts"); httpOpts != nil {
				httpPath := ""
				if path := httpOpts["path"]; path != nil {
					if pathSlice, ok := path.([]interface{}); ok && len(pathSlice) > 0 {
						httpPath = fmt.Sprintf("%v", pathSlice[0])
					} else if pathStr, ok := path.(string); ok {
						httpPath = pathStr
					}
				}
				if httpPath != "" {
					result.Append(fmt.Sprintf(",path=%s", httpPath))
				}

				httpHost := ""
				if headers := GetMap(httpOpts, "headers"); headers != nil {
					if host := headers["Host"]; host != nil {
						if hostSlice, ok := host.([]interface{}); ok && len(hostSlice) > 0 {
							httpHost = fmt.Sprintf("%v", hostSlice[0])
						} else if hostStr, ok := host.(string); ok {
							httpHost = hostStr
						}
					}
				}
				if httpHost != "" {
					result.Append(fmt.Sprintf(",host=%s", httpHost))
				}
			}
		case "grpc":
			if err := appendLoonGrpc(result, proxy); err != nil {
				return "", err
			}
		case "xhttp":
			if err := appendLoonXhttp(result, proxy); err != nil {
				return "", err
			}
		default:
			return "", fmt.Errorf("network %s is unsupported", GetString(proxy, "network"))
		}
	} else {
		result.Append(",transport=tcp")
	}

	// tls;gRPC 的 over-tls 已在 transport 里写过
	if !isGrpc {
		result.AppendIfPresent(",over-tls=%v", "tls")
	}

	// tls verification
	result.AppendIfPresent(",skip-cert-verify=%v", "skip-cert-verify")

	// VLESS Encryption 拆成 encryption-*(上游 85948dcf / f01b6ad7),再写 flow
	if err := appendLoonVlessEncryption(result, encryption); err != nil {
		return "", err
	}
	if isXtls {
		result.Append(",flow=" + flow)
	}

	if isReality {
		// SNI - compatible with both SubStore's "sni" and miaomiaowu's "servername"
		if sni := GetSNI(proxy); sni != "" {
			result.Append(fmt.Sprintf(",sni=%s", sni))
		}
		result.AppendIfPresent(",public-key=\"%s\"", "reality-opts.public-key")
		result.AppendIfPresent(",short-id=%s", "reality-opts.short-id")
	} else {
		// SNI - compatible with both SubStore's "sni" and miaomiaowu's "servername"
		// gRPC / XHTTP 下 Loon 用 sni= 而不是 tls-name=(上游 92ea17c8 / 08b272c5)
		if sni := GetSNI(proxy); sni != "" {
			if isGrpc || isXhttp {
				result.Append(fmt.Sprintf(",sni=%s", sni))
			} else {
				result.Append(fmt.Sprintf(",tls-name=%s", sni))
			}
		}
		result.AppendIfPresent(",tls-cert-sha256=%s", "tls-fingerprint")
		result.AppendIfPresent(",tls-pubkey-sha256=%s", "tls-pubkey-sha256")
	}

	// tfo
	result.AppendIfPresent(",fast-open=%v", "tfo")

	// block-quic
	p.appendBlockQuic(result, proxy)

	// udp
	if GetBool(proxy, "udp") {
		result.Append(",udp=true")
	}

	// tls-profile / alpn 只在 TLS / REALITY / Vision 时输出;gRPC / XHTTP 的 alpn 已在 transport 里写过(上游 08b272c5 / fbd4230c)
	if GetBool(proxy, "tls") || isReality || isXtls {
		appendLoonTLSProfile(result, proxy)
	}
	if !isGrpc && !isXhttp && (GetBool(proxy, "tls") || isReality || isXtls) {
		appendLoonAlpn(result, proxy)
	}

	// ip-version

	p.appendIPVersion(result, proxy)

	return result.String(), nil
}

func (p *LoonProducer) http(proxy Proxy) (string, error) {
	result := NewResult(proxy)
	proxyType := "http"
	if GetBool(proxy, "tls") {
		proxyType = "https"
	}

	result.Append(fmt.Sprintf("%s=%s,%s,%d",
		GetString(proxy, "name"),
		proxyType,
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(",%s", "username")
	result.AppendIfPresent(",\"%s\"", "password")

	// SNI - compatible with both SubStore's "sni" and miaomiaowu's "servername"
	if sni := GetSNI(proxy); sni != "" {
		result.Append(fmt.Sprintf(",sni=%s", sni))
	}

	// tls verification
	result.AppendIfPresent(",skip-cert-verify=%v", "skip-cert-verify")
	if GetBool(proxy, "tls") {
		appendLoonTLSProfile(result, proxy)
		appendLoonAlpn(result, proxy)
	}

	// tfo
	result.AppendIfPresent(",tfo=%v", "tfo")

	// block-quic
	p.appendBlockQuic(result, proxy)

	// ip-version
	p.appendIPVersion(result, proxy)

	return result.String(), nil
}

func (p *LoonProducer) socks5(proxy Proxy) (string, error) {
	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=socks5,%s,%d",
		GetString(proxy, "name"),
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(",%s", "username")
	result.AppendIfPresent(",\"%s\"", "password")

	// tls
	result.AppendIfPresent(",over-tls=%v", "tls")

	// SNI - compatible with both SubStore's "sni" and miaomiaowu's "servername"
	if sni := GetSNI(proxy); sni != "" {
		result.Append(fmt.Sprintf(",sni=%s", sni))
	}

	// tls verification
	result.AppendIfPresent(",skip-cert-verify=%v", "skip-cert-verify")
	if GetBool(proxy, "tls") {
		appendLoonTLSProfile(result, proxy)
		appendLoonAlpn(result, proxy)
	}

	// tfo
	result.AppendIfPresent(",tfo=%v", "tfo")

	// block-quic
	p.appendBlockQuic(result, proxy)

	// udp
	if GetBool(proxy, "udp") {
		result.Append(",udp=true")
	}

	// ip-version
	p.appendIPVersion(result, proxy)

	return result.String(), nil
}

func (p *LoonProducer) wireguard(proxy Proxy) (string, error) {
	// Handle peers array
	if peers, ok := proxy["peers"].([]interface{}); ok && len(peers) > 0 {
		if peer, ok := peers[0].(map[string]interface{}); ok {
			proxy["server"] = peer["server"]
			proxy["port"] = peer["port"]
			proxy["ip"] = peer["ip"]
			proxy["ipv6"] = peer["ipv6"]
			proxy["public-key"] = peer["public-key"]
			proxy["preshared-key"] = peer["pre-shared-key"]
			proxy["allowed-ips"] = peer["allowed-ips"]
			proxy["reserved"] = peer["reserved"]
		}
	}

	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=wireguard", GetString(proxy, "name")))

	// 可选字段只在非空 / 非零时输出:peers 覆盖会把缺失的 ip/ipv6 写成 nil,
	// 空串或 0 写出去就是 interface-ipv6= / mtu=0 这种坏值。
	if ip := GetString(proxy, "ip"); ip != "" {
		result.Append(fmt.Sprintf(",interface-ip=%s", ip))
	}
	if ipv6 := GetString(proxy, "ipv6"); ipv6 != "" {
		result.Append(fmt.Sprintf(",interface-ipv6=%s", ipv6))
	}

	if privateKey := GetString(proxy, "private-key"); privateKey != "" {
		result.Append(fmt.Sprintf(",private-key=\"%s\"", privateKey))
	}
	if mtu := GetInt(proxy, "mtu"); mtu > 0 {
		result.Append(fmt.Sprintf(",mtu=%d", mtu))
	}

	// DNS handling
	if IsPresent(proxy, "dns") {
		dns := proxy["dns"]
		if dnsSlice, ok := dns.([]interface{}); ok {
			var dnsv6 string
			var dnsStr string
			for _, d := range dnsSlice {
				dStr := fmt.Sprintf("%v", d)
				if IsIPv6(dStr) {
					dnsv6 = dStr
				} else if IsIPv4(dStr) {
					if dnsStr == "" {
						dnsStr = dStr
					}
				} else {
					if dnsStr == "" {
						dnsStr = dStr
					}
				}
			}
			if dnsStr != "" {
				proxy["dns"] = dnsStr
			}
			if dnsv6 != "" {
				proxy["dnsv6"] = dnsv6
			}
		}
	}
	result.AppendIfPresent(",dns=%s", "dns")
	result.AppendIfPresent(",dnsv6=%s", "dnsv6")

	// keepalive:两种写法只输出一次,且只在 >0 时输出(以前两个都在时会写出两个 keepalive=,0 也照写)
	if keepalive := wireGuardKeepalive(proxy); keepalive > 0 {
		result.Append(fmt.Sprintf(",keepalive=%d", keepalive))
	}

	// allowed-ips:显式配置优先;没配时默认只走 v4,有隧道 v6 地址才加 ::/0。
	// 以前默认无条件带 ::/0,主控对只有 v4 的服务器不下发 ipv6 后,v6 流量会被导进
	// 一个没有 v6 地址的隧道里(与 sing-box 的默认值口径一致)。
	allowedIps := "0.0.0.0/0"
	if GetString(proxy, "ipv6") != "" {
		allowedIps = "0.0.0.0/0,::/0"
	}
	if ips := wireGuardAllowedIPs(proxy["allowed-ips"]); len(ips) > 0 {
		allowedIps = strings.Join(ips, ",")
	}

	// reserved
	var reservedStr string
	if res, ok := proxy["reserved"].([]interface{}); ok {
		var resStrs []string
		for _, r := range res {
			resStrs = append(resStrs, fmt.Sprintf("%v", r))
		}
		reservedStr = strings.Join(resStrs, ",")
	} else if res, ok := proxy["reserved"].(string); ok {
		reservedStr = res
	}

	// preshared-key
	presharedKey := GetString(proxy, "preshared-key")
	if presharedKey == "" {
		presharedKey = GetString(proxy, "pre-shared-key")
	}

	// Build peers
	peersBuilder := fmt.Sprintf(",peers=[{public-key=\"%s\",allowed-ips=\"%s\",endpoint=%s:%d",
		GetString(proxy, "public-key"),
		allowedIps,
		GetString(proxy, "server"),
		GetInt(proxy, "port"))

	if reservedStr != "" {
		peersBuilder += fmt.Sprintf(",reserved=[%s]", reservedStr)
	}
	if presharedKey != "" {
		peersBuilder += fmt.Sprintf(",preshared-key=\"%s\"", presharedKey)
	}
	peersBuilder += "}]"

	result.Append(peersBuilder)

	// ip-version
	p.appendIPVersion(result, proxy)

	// block-quic
	p.appendBlockQuic(result, proxy)

	return result.String(), nil
}

func (p *LoonProducer) hysteria2(proxy Proxy) (string, error) {
	// 混淆:Salamander 与 Gecko(上游 cf8c0bb9);Gecko 必须带密码,混淆密码为空等于没开
	obfs := GetString(proxy, "obfs")
	obfsPassword := ""
	if v := proxy["obfs-password"]; v != nil {
		obfsPassword = loonValueText(v)
	}
	if obfs == "gecko" && obfsPassword == "" {
		return "", fmt.Errorf("Loon Hysteria 2 Gecko requires obfs-password")
	}
	if obfsPassword != "" && obfs != "salamander" && obfs != "gecko" {
		return "", fmt.Errorf("Loon Hysteria 2 only supports Salamander and Gecko obfuscation")
	}

	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=Hysteria2,%s,%d",
		GetString(proxy, "name"),
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(",\"%s\"", "password")

	// SNI - compatible with both SubStore's "sni" and miaomiaowu's "servername"
	if sni := GetSNI(proxy); sni != "" {
		result.Append(fmt.Sprintf(",tls-name=%s", sni))
	}
	result.AppendIfPresent(",tls-cert-sha256=%s", "tls-fingerprint")
	result.AppendIfPresent(",tls-pubkey-sha256=%s", "tls-pubkey-sha256")
	result.AppendIfPresent(",skip-cert-verify=%v", "skip-cert-verify")

	// salamander-password / gecko-password:带逗号或空白时加引号,gecko 的一律加引号;
	// gecko 密码含双引号或控制字符(写不进 Loon 的一行)时改写 gecko-password-base64(UTF-8 的 Base64)。
	// salamander 密码含双引号或换行时整条跳过(上游 formatLoonValue 报错)
	if obfsPassword != "" {
		if obfs == "gecko" && strings.ContainsFunc(obfsPassword, loonGeckoNeedsBase64) {
			result.Append(",gecko-password-base64=" + base64.StdEncoding.EncodeToString([]byte(obfsPassword)))
		} else {
			text, err := loonFormatValue(obfsPassword, obfs == "gecko")
			if err != nil {
				return "", err
			}
			result.Append(fmt.Sprintf(",%s-password=%s", obfs, text))
		}
	}

	// tfo
	result.AppendIfPresent(",fast-open=%v", "tfo")

	// block-quic
	p.appendBlockQuic(result, proxy)

	// udp
	if GetBool(proxy, "udp") {
		result.Append(",udp=true")
	}

	// download-bandwidth
	if IsPresent(proxy, "down") {
		down := GetString(proxy, "down")
		// Extract digits from down string (matches /\d+/ in JS)
		re := regexp.MustCompile(`\d+`)
		matches := re.FindString(down)
		if matches == "" {
			matches = "0"
		}
		result.Append(fmt.Sprintf(",download-bandwidth=%s", matches))
	}

	// ecn 归一成 true / false(上游 8edb26fe):Surge 的 on / off / auto 里 auto 在 Loon 没有对应,不输出
	switch proxy["ecn"] {
	case true, "true", "on":
		result.Append(",ecn=true")
	case false, "false", "off":
		result.Append(",ecn=false")
	}

	// 端口跳跃（对齐 Sub-Store）
	if IsPresent(proxy, "ports") {
		if ports := strings.TrimSpace(fmt.Sprintf("%v", proxy["ports"])); ports != "" {
			result.Append(fmt.Sprintf(`,server-ports="%s"`, ports))
		}
	}
	if IsPresent(proxy, "hop-interval") {
		result.Append(fmt.Sprintf(",hop-interval=%v", proxy["hop-interval"]))
	}

	// tls-profile / alpn
	appendLoonTLSProfile(result, proxy)
	appendLoonAlpn(result, proxy)

	// ip-version
	p.appendIPVersion(result, proxy)

	return result.String(), nil
}

func (p *LoonProducer) anytls(proxy Proxy) (string, error) {
	result := NewResult(proxy)
	result.Append(fmt.Sprintf(`%s=anytls,%s,%d,"%s"`,
		GetString(proxy, "name"),
		GetString(proxy, "server"),
		GetInt(proxy, "port"),
		GetString(proxy, "password")))

	for _, key := range []string{"idle-session-timeout", "max-stream-count"} {
		if IsPresent(proxy, key) {
			if v := GetInt(proxy, key); v > 0 {
				result.Append(fmt.Sprintf(",%s=%d", key, v))
			}
		}
	}

	// tls verification
	result.AppendIfPresent(",skip-cert-verify=%v", "skip-cert-verify")
	appendLoonTLSProfile(result, proxy)
	appendLoonAlpn(result, proxy)

	// sni
	if sni := GetSNI(proxy); sni != "" {
		result.Append(fmt.Sprintf(",tls-name=%s", sni))
	}
	result.AppendIfPresent(",tls-cert-sha256=%s", "tls-fingerprint")
	result.AppendIfPresent(",tls-pubkey-sha256=%s", "tls-pubkey-sha256")

	// tfo
	result.AppendIfPresent(",fast-open=%v", "tfo")

	// block-quic
	p.appendBlockQuic(result, proxy)

	// udp
	if GetBool(proxy, "udp") {
		result.Append(",udp=true")
	}

	// ip-version
	p.appendIPVersion(result, proxy)

	return result.String(), nil
}

// Helper methods

// loonGeckoNeedsBase64 上游 /["\p{Cc}\u2028\u2029]/:双引号、C0 / C1 控制字符、行 / 段分隔符。
func loonGeckoNeedsBase64(r rune) bool {
	return r == '"' || unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
}

// appendLoonTLSProfile Loon 的 tls-profile(上游 Sub-Store 3078e159 / 07d94ef9 / e08f1b19):
// 写了合法的 _loon_tls_profile 就用它;否则 REALITY 开了 mlkem 时按指纹取 safari-ios-26 / chrome147,
// 再否则 chrome → chrome、safari / ios → safari-ios18;其余不输出。
func appendLoonTLSProfile(result *Result, proxy Proxy) {
	if v := loonTLSProfile(proxy); v != "" {
		result.Append(",tls-profile=" + v)
	}
}

func loonTLSProfile(proxy Proxy) string {
	switch v := strings.TrimSpace(GetString(proxy, "_loon_tls_profile")); v {
	case "global", "default", "safari-ios18", "safari-ios-26", "chrome", "chrome147":
		return v
	}
	fingerprint := strings.TrimSpace(GetString(proxy, "client-fingerprint"))
	if reality := GetMap(proxy, "reality-opts"); reality != nil && GetBool(reality, "support-x25519mlkem768") {
		if fingerprint == "safari" || fingerprint == "ios" {
			return "safari-ios-26"
		}
		return "chrome147"
	}
	switch fingerprint {
	case "chrome":
		return "chrome"
	case "safari", "ios":
		return "safari-ios18"
	}
	return ""
}

// loonAlpnList alpn 可以是列表或逗号分隔的字符串,去空白去空项
func loonAlpnList(v interface{}) []string {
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
	var out []string
	for _, item := range raw {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// appendLoonAlpn 输出 alpn（数组逗号拼接 + 引号，对齐 Sub-Store：alpn="h2,http/1.1"）。
func appendLoonAlpn(result *Result, proxy Proxy) {
	if alpn := loonAlpnList(proxy["alpn"]); len(alpn) > 0 {
		result.Append(fmt.Sprintf(`,alpn="%s"`, strings.Join(alpn, ",")))
	}
}

func (p *LoonProducer) appendIPVersion(result *Result, proxy Proxy) {
	if IsPresent(proxy, "ip-version") {
		ipVersion := GetString(proxy, "ip-version")
		mappedVersion := loonIPVersions[ipVersion]
		if mappedVersion == "" {
			mappedVersion = ipVersion
		}
		result.Append(fmt.Sprintf(",ip-mode=%s", mappedVersion))
	}
}

func (p *LoonProducer) appendBlockQuic(result *Result, proxy Proxy) {
	blockQuic := GetString(proxy, "block-quic")
	switch blockQuic {
	case "on":
		result.Append(",block-quic=true")
	case "off":
		result.Append(",block-quic=false")
	}
}

func (p *LoonProducer) appendShadowTLS(result *Result, proxy Proxy) error {
	if IsPresent(proxy, "shadow-tls-password") {
		result.Append(fmt.Sprintf(",shadow-tls-password=%s", GetString(proxy, "shadow-tls-password")))
		result.AppendIfPresent(",shadow-tls-version=%d", "shadow-tls-version")
		result.AppendIfPresent(",shadow-tls-sni=%s", "shadow-tls-sni")
		result.AppendIfPresent(",udp-port=%d", "udp-port")
	} else if GetString(proxy, "plugin") == "shadow-tls" {
		if pluginOpts := GetMap(proxy, "plugin-opts"); pluginOpts != nil {
			password := GetString(pluginOpts, "password")
			if password != "" {
				result.Append(fmt.Sprintf(",shadow-tls-password=%s", password))

				if host := GetString(pluginOpts, "host"); host != "" {
					result.Append(fmt.Sprintf(",shadow-tls-sni=%s", host))
				}

				version := GetInt(pluginOpts, "version")
				if version > 0 {
					if version < 2 {
						return fmt.Errorf("shadow-tls version %d is not supported", version)
					}
					result.Append(fmt.Sprintf(",shadow-tls-version=%d", version))
				}

				appendLoonTLSProfile(result, proxy)
				// shadow-tls 的 alpn 优先取 plugin-opts 里的
				alpn := loonAlpnList(pluginOpts["alpn"])
				if len(alpn) == 0 {
					alpn = loonAlpnList(proxy["alpn"])
				}
				if len(alpn) > 0 {
					result.Append(fmt.Sprintf(`,alpn="%s"`, strings.Join(alpn, ",")))
				}
				result.AppendIfPresent(",udp-port=%d", "udp-port")
			}
		}
	}
	return nil
}

// loonFormatVmessSecurity 镜像 JS 的 formatLoonVmessSecurity。
//
// 先按 clash 的支持值归一(不认的回落 auto),再把 chacha20-poly1305 换成 Loon 用的
// ietf 拼法。从前这里把 cipher 原样透出 —— clash 配置里合法的 chacha20-poly1305
// 到了 Loon 就不认,和 QX 那处是同一次移植漏的同类问题。
func loonFormatVmessSecurity(security string) string {
	normalized := clashNormalizeVmessSecurity(security)
	if normalized == "chacha20-poly1305" {
		return "chacha20-ietf-poly1305"
	}
	return normalized
}
