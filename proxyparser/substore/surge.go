package substore

import (
	"fmt"
	"regexp"
	"strings"
)

// SurgeProducer implements Surge format converter
type SurgeProducer struct {
	producerType string
	helper       *ProxyHelper
}

var ipVersions = map[string]string{
	"dual":        "dual",
	"ipv4":        "v4-only",
	"ipv6":        "v6-only",
	"ipv4-prefer": "prefer-v4",
	"ipv6-prefer": "prefer-v6",
}

// NewSurgeProducer creates a new Surge producer
func NewSurgeProducer() *SurgeProducer {
	return &SurgeProducer{
		producerType: "surge",
		helper:       NewProxyHelper(),
	}
}

// GetType returns the producer type
func (p *SurgeProducer) GetType() string {
	return p.producerType
}

// Produce converts proxies to Surge format
func (p *SurgeProducer) Produce(proxies []Proxy, outputType string, opts *ProduceOptions) (interface{}, error) {
	if opts == nil {
		opts = &ProduceOptions{}
	}

	// 先记下实际输出了哪些节点:dialer-proxy 指向被跳过的节点(WG / VLESS 等)时,
	// underlying-proxy 就是悬空引用,Surge 拒载。口径同 policy_prune.go:只认「输入里有、
	// 却没输出」的名字,不认识的名字(模板里的策略组)原样保留。
	type surgeLine struct{ line, dialer string }
	var produced []surgeLine
	inputNames := make([]string, 0, len(proxies))
	outputNames := make(map[string]bool, len(proxies))
	for _, proxy := range proxies {
		// 取原名:ProduceOne 会清洗名字里的 = 和 ,,dialer-proxy 引用的是原名
		name := GetString(proxy, "name")
		inputNames = append(inputNames, name)
		line, err := p.ProduceOne(proxy, outputType, opts)
		if err != nil && !opts.IncludeUnsupportedProxy {
			continue
		}
		if line == "" {
			continue
		}
		outputNames[name] = true
		produced = append(produced, surgeLine{line: line, dialer: GetString(proxy, "dialer-proxy")})
	}
	pruned := prunePolicyGroups(nil, inputNames, outputNames)

	var result []string
	for _, l := range produced {
		line := l.line
		// convert dailer-proxy to underlying-proxy
		if l.dialer != "" && !pruned.Dangling(l.dialer) {
			line += fmt.Sprintf(", underlying-proxy=%s", l.dialer)
		}
		result = append(result, line)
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

// ProduceOne converts a single proxy to Surge format
func (p *SurgeProducer) ProduceOne(proxy Proxy, outputType string, opts *ProduceOptions) (string, error) {
	// Check for unsupported ws network with v2ray-http-upgrade
	if GetString(proxy, "network") == "ws" {
		if wsOpts := GetMap(proxy, "ws-opts"); wsOpts != nil {
			if GetBool(wsOpts, "v2ray-http-upgrade") {
				return "", fmt.Errorf("platform Surge does not support network ws with http upgrade")
			}
		}
	}

	// Clean proxy name
	name := p.helper.GetProxyName(proxy)
	name = strings.ReplaceAll(name, "=", "")
	name = strings.ReplaceAll(name, ",", "")
	proxy["name"] = name

	// Convert ports to string if present
	if IsPresent(proxy, "ports") {
		proxy["ports"] = fmt.Sprintf("%v", proxy["ports"])
	}

	proxyType := p.helper.GetProxyType(proxy)
	includeUnsupported := opts != nil && opts.IncludeUnsupportedProxy

	switch proxyType {
	case "ss":
		return p.shadowsocks(proxy, includeUnsupported)
	case "trojan":
		return p.trojan(proxy)
	case "vmess":
		return p.vmess(proxy, includeUnsupported)
	case "http":
		return p.http(proxy)
	case "direct":
		return p.direct(proxy)
	case "socks5":
		return p.socks5(proxy)
	case "snell":
		return p.snell(proxy)
	case "tuic":
		return p.tuic(proxy)
	case "wireguard-surge":
		return p.wireguardSurge(proxy)
	case "hysteria2":
		return p.hysteria2(proxy)
	case "ssh":
		return p.ssh(proxy)
	case "trusttunnel":
		return p.trustTunnel(proxy)
	case "masque-surge":
		return p.masqueSurge(proxy)
	case "wireguard":
		if includeUnsupported {
			return p.wireguard(proxy)
		}
		return "", fmt.Errorf("platform Surge does not support proxy type: %s", proxyType)
	case "vless":
		if opts == nil || !opts.SurgeVLESS {
			return "", fmt.Errorf("platform Surge does not support proxy type: %s (needs iOS 6.0 / Mac 6.12, off by default)", proxyType)
		}
		return p.vless(proxy)
	case "anytls":
		// anytls-tcp 是 Surge 原生支持(5.9+),默认输出;只有 reality / 非 tcp network 才是 Surge 真不支持的。
		network := GetString(proxy, "network")
		if network != "" && network != "tcp" {
			return "", fmt.Errorf("platform Surge does not support proxy type %s with network %s", proxyType, network)
		}
		if IsPresent(proxy, "reality-opts") {
			return "", fmt.Errorf("platform Surge does not support proxy type %s with reality", proxyType)
		}
		return p.anytls(proxy)
	default:
		return "", fmt.Errorf("platform Surge does not support proxy type: %s", proxyType)
	}
}

func (p *SurgeProducer) shadowsocks(proxy Proxy, _ bool) (string, error) {
	result := &Result{Proxy: proxy}
	result.Append(fmt.Sprintf("%s=%s,%s,%d",
		GetString(proxy, "name"),
		GetString(proxy, "type"),
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	cipher := GetString(proxy, "cipher")
	if cipher == "" {
		cipher = "none"
	}

	supportedCiphers := []string{
		"aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
		"chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
		"rc4", "rc4-md5",
		"aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
		"aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
		"bf-cfb", "camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb",
		"cast5-cfb", "des-cfb", "idea-cfb", "rc2-cfb", "seed-cfb",
		"salsa20", "chacha20", "chacha20-ietf", "none",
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

	result.Append(fmt.Sprintf(",encrypt-method=%s", cipher))
	result.AppendIfPresent(`,password="%s"`, "password")

	p.appendIPVersion(result, proxy)
	p.appendCommonOptionsUDP(result, proxy, true)

	// obfs
	if IsPresent(proxy, "plugin") {
		plugin := GetString(proxy, "plugin")
		if plugin == "obfs" {
			pluginOpts := GetMap(proxy, "plugin-opts")
			if pluginOpts != nil {
				result.Append(fmt.Sprintf(",obfs=%s", GetString(pluginOpts, "mode")))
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

	p.appendShadowTLS(result, proxy)
	return result.String(), nil
}

func (p *SurgeProducer) trojan(proxy Proxy) (string, error) {
	result := &Result{Proxy: proxy}
	result.Append(fmt.Sprintf("%s=%s,%s,%d",
		GetString(proxy, "name"),
		GetString(proxy, "type"),
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(`,password="%s"`, "password")
	p.appendIPVersion(result, proxy)
	p.appendCommonOptions(result, proxy)
	// 传输 Surge 不支持(gRPC 等)时跳过整条;从前忽略了这个错误,gRPC 节点被当成 TCP 输出,导得进去却连不上
	if err := p.handleTransport(result, proxy, false); err != nil {
		return "", err
	}
	p.appendTLS(result, proxy)
	p.appendShadowTLS(result, proxy)

	return result.String(), nil
}

func (p *SurgeProducer) anytls(proxy Proxy) (string, error) {
	result := &Result{Proxy: proxy}
	result.Append(fmt.Sprintf("%s=%s,%s,%d",
		GetString(proxy, "name"),
		GetString(proxy, "type"),
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(`,password="%s"`, "password")
	p.appendIPVersion(result, proxy)
	p.appendCommonOptions(result, proxy)
	p.appendTLS(result, proxy)
	result.AppendIfPresent(`,reuse=%v`, "reuse")

	return result.String(), nil
}

func (p *SurgeProducer) vmess(proxy Proxy, includeUnsupported bool) (string, error) {
	result := &Result{Proxy: proxy}
	result.Append(fmt.Sprintf("%s=%s,%s,%d",
		GetString(proxy, "name"),
		GetString(proxy, "type"),
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(`,username=%s`, "uuid")
	// encrypt-method 从前整个漏掉了(JS 侧一直在写)。auto 按 JS 的约定不输出,
	// 交给 Surge 自己挑;其余按它认的拼法写出来。
	if m := surgeFormatVmessEncryptMethod(GetString(proxy, "cipher")); m != "" {
		result.Append(fmt.Sprintf(",encrypt-method=%s", m))
	}
	p.appendIPVersion(result, proxy)
	p.appendCommonOptions(result, proxy)
	if err := p.handleTransport(result, proxy, includeUnsupported); err != nil {
		return "", err
	}

	// AEAD
	if IsPresent(proxy, "aead") {
		result.Append(fmt.Sprintf(",vmess-aead=%v", GetBool(proxy, "aead")))
	} else {
		result.Append(fmt.Sprintf(",vmess-aead=%v", GetInt(proxy, "alterId") == 0))
	}

	p.appendTLS(result, proxy)
	p.appendShadowTLS(result, proxy)

	return result.String(), nil
}

// vless Surge 的 VLESS(iOS 6.0 / Mac 6.12+,见 https://manual.nssurge.com/policies/vless.html):
// 传输 RAW / WebSocket / gRPC,安全 无 / TLS / REALITY,flow 只有 xtls-rprx-vision(-udp443),
// UDP 一律 XUDP 不用写。不支持 XHTTP / HTTPUpgrade / mKCP / VLESS Encryption,这几种跳过。
func (p *SurgeProducer) vless(proxy Proxy) (string, error) {
	if enc := strings.TrimSpace(GetString(proxy, "encryption")); enc != "" && enc != "none" {
		return "", fmt.Errorf("platform Surge does not support VLESS encryption %s", enc)
	}
	network := GetString(proxy, "network")
	switch network {
	case "", "tcp", "raw", "none":
		// raw 是 Xray 新版对 tcp 的叫法,none 是部分分享链接的写法,都按 RAW 处理
		network = "tcp"
	case "ws", "grpc":
	default:
		return "", fmt.Errorf("platform Surge does not support VLESS network %s", network)
	}
	reality := GetMap(proxy, "reality-opts")
	publicKey := ""
	if reality != nil {
		publicKey = GetString(reality, "public-key")
		if publicKey == "" {
			return "", fmt.Errorf("VLESS REALITY without public-key")
		}
	}
	secure := publicKey != "" || GetBool(proxy, "tls")
	// WebSocket 只能配 无 / TLS,不能配 REALITY(手册的组合表;与 Sub-Store 091e6f8d 一致)
	if network == "ws" && publicKey != "" {
		return "", fmt.Errorf("platform Surge does not support VLESS WebSocket with REALITY")
	}
	flow := GetString(proxy, "flow")
	switch flow {
	case "":
	case "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		// Vision 只能配 RAW + TLS / REALITY,WebSocket、gRPC 都不行
		if !secure || network != "tcp" {
			return "", fmt.Errorf("platform Surge does not support VLESS flow %s without TLS / REALITY or over %s", flow, network)
		}
	default:
		return "", fmt.Errorf("platform Surge does not support VLESS flow %s", flow)
	}
	if network == "grpc" && !secure {
		return "", fmt.Errorf("platform Surge does not support VLESS gRPC without TLS / REALITY")
	}

	result := &Result{Proxy: proxy}
	result.Append(fmt.Sprintf("%s=vless,%s,%d",
		GetString(proxy, "name"),
		GetString(proxy, "server"),
		GetInt(proxy, "port")))
	result.AppendIfPresent(`,username=%s`, "uuid")
	if flow != "" {
		result.Append(",flow=" + flow)
	}
	p.appendIPVersion(result, proxy)
	p.appendCommonOptions(result, proxy)

	switch network {
	case "ws":
		p.handleTransport(result, proxy, false)
	case "grpc":
		result.Append(",grpc=true")
		if opts := GetMap(proxy, "grpc-opts"); opts != nil {
			if name := GetString(opts, "grpc-service-name"); name != "" {
				result.Append(",grpc-service-name=" + name)
			}
			// 分享链接里的 mode / authority(解析时记在 _grpc-type / _grpc-authority)
			switch mode := strings.ToLower(strings.TrimSpace(GetAnyString(opts, "_grpc-type"))); mode {
			case "gun", "multi":
				result.Append(",grpc-mode=" + mode)
			}
			if authority := strings.TrimSpace(GetAnyString(opts, "_grpc-authority")); authority != "" {
				result.Append(",grpc-authority=" + authority)
			}
		}
	}

	if publicKey != "" {
		// REALITY 隐含 TLS:不写 tls=true;证书校验 / 钉证书对 REALITY 不适用,也不写。
		result.Append(",reality-public-key=" + publicKey)
		if sid := GetString(reality, "short-id"); sid != "" {
			result.Append(",reality-short-id=" + sid)
		}
		if sni := GetSNI(proxy); sni != "" {
			result.Append(",sni=" + sni)
		}
		if alpn := GetStringSlice(proxy, "alpn"); len(alpn) > 0 {
			result.Append(fmt.Sprintf(`,alpn="%s"`, strings.Join(alpn, ",")))
		}
	} else if GetBool(proxy, "tls") {
		p.appendTLS(result, proxy)
	}

	return result.String(), nil
}

func (p *SurgeProducer) http(proxy Proxy) (string, error) {
	if headers := GetMap(proxy, "headers"); len(headers) > 0 {
		return "", fmt.Errorf("headers is unsupported")
	}

	result := &Result{Proxy: proxy}
	proxyType := "http"
	if GetBool(proxy, "tls") {
		proxyType = "https"
	}

	result.Append(fmt.Sprintf("%s=%s,%s,%d",
		GetString(proxy, "name"),
		proxyType,
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(`,username="%s"`, "username")
	result.AppendIfPresent(`,password="%s"`, "password")
	p.appendIPVersion(result, proxy)
	p.appendCommonOptions(result, proxy)
	p.appendTLS(result, proxy)
	p.appendShadowTLS(result, proxy)

	return result.String(), nil
}

func (p *SurgeProducer) direct(proxy Proxy) (string, error) {
	result := &Result{Proxy: proxy}
	result.Append(fmt.Sprintf("%s=direct", GetString(proxy, "name")))

	p.appendIPVersion(result, proxy)
	p.appendCommonOptions(result, proxy)

	return result.String(), nil
}

func (p *SurgeProducer) socks5(proxy Proxy) (string, error) {
	result := &Result{Proxy: proxy}
	proxyType := "socks5"
	if GetBool(proxy, "tls") {
		proxyType = "socks5-tls"
	}

	result.Append(fmt.Sprintf("%s=%s,%s,%d",
		GetString(proxy, "name"),
		proxyType,
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(`,username="%s"`, "username")
	result.AppendIfPresent(`,password="%s"`, "password")
	p.appendIPVersion(result, proxy)

	// Note: tfo is not supported by Surge for socks5, so we skip it here
	result.AppendIfPresent(`,no-error-alert=%v`, "no-error-alert")
	result.AppendIfPresent(`,udp-relay=%v`, "udp")
	result.AppendIfPresent(`,test-url=%s`, "test-url")
	result.AppendIfPresent(`,test-timeout=%d`, "test-timeout")
	result.AppendIfPresent(`,test-udp=%s`, "test-udp")
	result.AppendIfPresent(`,hybrid=%s`, "hybrid")
	result.AppendIfPresent(`,tos=%s`, "tos")
	result.AppendIfPresent(`,allow-other-interface=%s`, "allow-other-interface")
	result.AppendIfPresent(`,interface=%s`, "interface-name")
	result.AppendIfPresent(`,interface=%s`, "interface")
	result.AppendIfPresent(`,block-quic=%s`, "block-quic")
	result.AppendIfPresent(`,underlying-proxy=%s`, "underlying-proxy")

	p.appendTLS(result, proxy)
	p.appendShadowTLS(result, proxy)

	return result.String(), nil
}

func (p *SurgeProducer) snell(proxy Proxy) (string, error) {
	// obfs-opts 里的 shadow-tls 换成 plugin 写法,下面 appendShadowTLS 才输出 shadow-tls-*,obfs 段也不会写成 obfs=shadow-tls
	proxy = snellShadowTLSAsPlugin(proxy)
	result := &Result{Proxy: proxy}
	result.Append(fmt.Sprintf("%s=%s,%s,%d",
		GetString(proxy, "name"),
		GetString(proxy, "type"),
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(`,version=%d`, "version")
	result.AppendIfPresent(`,psk=%s`, "psk")
	// Snell v6 的传输模式(default / unshaped / unsafe-raw)。**只有 v6 有这个参数** ——
	// 与 Sub-Store 上游一致(`if (Number(proxy.version) === 6)`)。v4/v5 的 mode 在
	// obfs-opts.mode 里、含义是混淆方式,把它输出到顶层是另一回事。
	// 漏掉时 Surge 只能按默认的 default 跑,用户在面板里选的 unshaped 不生效。
	if GetInt(proxy, "version") == 6 {
		result.AppendIfPresent(`,mode=%s`, "mode")
	}
	p.appendIPVersion(result, proxy)
	p.appendCommonOptions(result, proxy)

	// obfs
	if obfsOpts := GetMap(proxy, "obfs-opts"); obfsOpts != nil {
		if mode := GetString(obfsOpts, "mode"); mode != "" {
			result.Append(fmt.Sprintf(",obfs=%s", mode))
		}
		if host := GetString(obfsOpts, "host"); host != "" {
			result.Append(fmt.Sprintf(",obfs-host=%s", host))
		}
		if path := GetString(obfsOpts, "path"); path != "" {
			result.Append(fmt.Sprintf(",obfs-uri=%s", path))
		}
	}

	p.appendShadowTLS(result, proxy)

	// reuse 保持历史默认；tfo 只在节点显式配置时输出，避免擅自改变客户端行为。
	if IsPresent(proxy, "reuse") {
		result.Append(fmt.Sprintf(",reuse=%v", GetBool(proxy, "reuse")))
	} else {
		result.Append(",reuse=true")
	}
	// appendCommonOptions 已输出显式 tfo；这里只兼容旧字段 fast-open。
	if !IsPresent(proxy, "tfo") && IsPresent(proxy, "fast-open") {
		result.Append(fmt.Sprintf(",tfo=%v", GetBool(proxy, "fast-open")))
	}

	return result.String(), nil
}

func (p *SurgeProducer) tuic(proxy Proxy) (string, error) {
	result := &Result{Proxy: proxy}

	proxyType := GetString(proxy, "type")
	token := GetString(proxy, "token")
	if token == "" {
		proxyType = "tuic-v5"
	}

	result.Append(fmt.Sprintf("%s=%s,%s,%d",
		GetString(proxy, "name"),
		proxyType,
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(`,uuid=%s`, "uuid")
	result.AppendIfPresent(`,password="%s"`, "password")
	result.AppendIfPresent(`,token=%s`, "token")

	// port hopping
	if IsPresent(proxy, "ports") {
		ports := strings.ReplaceAll(GetString(proxy, "ports"), ",", ";")
		result.Append(fmt.Sprintf(`,port-hopping="%s"`, ports))
	}
	result.AppendIfPresent(`,port-hopping-interval=%s`, "hop-interval")

	p.appendIPVersion(result, proxy)

	// Common options except tfo (we handle it separately below)
	result.AppendIfPresent(`,no-error-alert=%v`, "no-error-alert")
	result.AppendIfPresent(`,test-url=%s`, "test-url")
	result.AppendIfPresent(`,test-timeout=%d`, "test-timeout")
	result.AppendIfPresent(`,test-udp=%s`, "test-udp")
	result.AppendIfPresent(`,hybrid=%s`, "hybrid")
	result.AppendIfPresent(`,tos=%s`, "tos")
	result.AppendIfPresent(`,allow-other-interface=%s`, "allow-other-interface")
	result.AppendIfPresent(`,interface=%s`, "interface-name")
	result.AppendIfPresent(`,interface=%s`, "interface")
	result.AppendIfPresent(`,block-quic=%s`, "block-quic")
	result.AppendIfPresent(`,underlying-proxy=%s`, "underlying-proxy")

	p.appendTLS(result, proxy)
	p.appendShadowTLS(result, proxy)

	// tfo: prefer tfo, fallback to fast-open
	if IsPresent(proxy, "tfo") {
		result.Append(fmt.Sprintf(",tfo=%v", GetBool(proxy, "tfo")))
	} else if IsPresent(proxy, "fast-open") {
		result.Append(fmt.Sprintf(",tfo=%v", GetBool(proxy, "fast-open")))
	}

	result.AppendIfPresent(`,ecn=%v`, "ecn")

	return result.String(), nil
}

func (p *SurgeProducer) wireguard(proxy Proxy) (string, error) {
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

	result := &Result{Proxy: proxy}
	name := GetString(proxy, "name")

	result.Append(fmt.Sprintf("# > WireGuard Proxy %s\n# %s=wireguard", name, name))

	sectionName := GetString(proxy, "section-name")
	if sectionName == "" {
		sectionName = name
		proxy["section-name"] = sectionName
	}

	result.AppendIfPresent(`,section-name=%s`, "section-name")
	p.appendCommonOptions(result, proxy)

	ipVersion := ipVersions[GetString(proxy, "ip-version")]
	if ipVersion == "" {
		ipVersion = GetString(proxy, "ip-version")
	}

	result.Append(fmt.Sprintf("\n# > WireGuard Section %s\n[WireGuard %s]\nprivate-key = %s",
		name, sectionName, GetString(proxy, "private-key")))

	result.AppendIfPresent(`\nself-ip = %s`, "ip")
	result.AppendIfPresent(`\nself-ip-v6 = %s`, "ipv6")

	// DNS
	if IsPresent(proxy, "dns") {
		dns := proxy["dns"]
		if dnsSlice, ok := dns.([]interface{}); ok {
			var dnsStrs []string
			for _, d := range dnsSlice {
				dnsStrs = append(dnsStrs, fmt.Sprintf("%v", d))
			}
			result.Append(fmt.Sprintf("\ndns-server = %s", strings.Join(dnsStrs, ", ")))
		} else if dnsStr, ok := dns.(string); ok {
			result.Append(fmt.Sprintf("\ndns-server = %s", dnsStr))
		}
	}

	result.AppendIfPresent(`\nmtu = %d`, "mtu")

	if ipVersion == "prefer-v6" {
		result.Append("\nprefer-ipv6 = true")
	}

	// allowed-ips
	var allowedIps string
	if ips, ok := proxy["allowed-ips"].([]interface{}); ok {
		var ipStrs []string
		for _, ip := range ips {
			ipStrs = append(ipStrs, fmt.Sprintf("%v", ip))
		}
		allowedIps = strings.Join(ipStrs, ",")
	} else if ips, ok := proxy["allowed-ips"].(string); ok {
		allowedIps = ips
	}

	// reserved
	var reserved string
	if res, ok := proxy["reserved"].([]interface{}); ok {
		var resStrs []string
		for _, r := range res {
			resStrs = append(resStrs, fmt.Sprintf("%v", r))
		}
		reserved = strings.Join(resStrs, "/")
	} else if res, ok := proxy["reserved"].(string); ok {
		reserved = res
	}

	// preshared-key
	presharedKey := GetString(proxy, "preshared-key")
	if presharedKey == "" {
		presharedKey = GetString(proxy, "pre-shared-key")
	}

	// Build peer
	peer := make(map[string]string)
	peer["public-key"] = GetString(proxy, "public-key")
	if allowedIps != "" {
		peer["allowed-ips"] = fmt.Sprintf(`"%s"`, allowedIps)
	}
	peer["endpoint"] = fmt.Sprintf("%s:%d", GetString(proxy, "server"), GetInt(proxy, "port"))

	keepalive := GetInt(proxy, "persistent-keepalive")
	if keepalive == 0 {
		keepalive = GetInt(proxy, "keepalive")
	}
	if keepalive > 0 {
		peer["keepalive"] = fmt.Sprintf("%d", keepalive)
	}
	if reserved != "" {
		peer["client-id"] = reserved
	}
	if presharedKey != "" {
		peer["preshared-key"] = presharedKey
	}

	var peerParts []string
	for k, v := range peer {
		if v != "" {
			peerParts = append(peerParts, fmt.Sprintf("%s = %s", k, v))
		}
	}
	result.Append(fmt.Sprintf("\npeer = (%s)", strings.Join(peerParts, ", ")))

	return result.String(), nil
}

func (p *SurgeProducer) wireguardSurge(proxy Proxy) (string, error) {
	result := &Result{Proxy: proxy}
	result.Append(fmt.Sprintf("%s=wireguard", GetString(proxy, "name")))

	result.AppendIfPresent(`,section-name=%s`, "section-name")
	p.appendIPVersion(result, proxy)
	p.appendCommonOptions(result, proxy)

	return result.String(), nil
}

func (p *SurgeProducer) hysteria2(proxy Proxy) (string, error) {
	// obfs:Surge 现在两种都收(上游 9405ac6f 加的 gecko),字段名各不相同。
	// 不再看 IncludeUnsupportedProxy:上游 f143710e(2026-03-28)起默认输出客户端支持的全部写法,
	// 这里漏跟,还留着「没开 include-unsupported 就拒掉一切 obfs」—— 主控从不设这个选项,
	// 带 salamander 的 HY2 节点因此从 Surge 订阅里整个消失(iluobei/miaomiaowuX#1445)。
	obfsPasswordField := map[string]string{
		"salamander": "salamander-password",
		"gecko":      "gecko-password",
	}[GetString(proxy, "obfs")]
	if IsPresent(proxy, "obfs-password") && obfsPasswordField == "" {
		return "", fmt.Errorf("only salamander and gecko obfs are supported")
	}

	result := &Result{Proxy: proxy}
	result.Append(fmt.Sprintf("%s=%s,%s,%d",
		GetString(proxy, "name"),
		GetString(proxy, "type"),
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(`,password="%s"`, "password")

	// port hopping
	if IsPresent(proxy, "ports") {
		ports := strings.ReplaceAll(GetString(proxy, "ports"), ",", ";")
		result.Append(fmt.Sprintf(`,port-hopping="%s"`, ports))
	}
	result.AppendIfPresent(`,port-hopping-interval=%s`, "hop-interval")

	// salamander / gecko obfs
	if IsPresent(proxy, "obfs-password") && obfsPasswordField != "" {
		result.Append(fmt.Sprintf(`,%s="%s"`, obfsPasswordField, GetString(proxy, "obfs-password")))
	}

	p.appendIPVersion(result, proxy)
	p.appendCommonOptions(result, proxy)
	p.appendTLS(result, proxy)
	p.appendShadowTLS(result, proxy)

	// download-bandwidth
	if down := GetString(proxy, "down"); down != "" {
		re := regexp.MustCompile(`\d+`)
		if match := re.FindString(down); match != "" {
			result.Append(fmt.Sprintf(",download-bandwidth=%s", match))
		}
	}

	result.AppendIfPresent(`,ecn=%v`, "ecn")

	return result.String(), nil
}

func (p *SurgeProducer) ssh(proxy Proxy) (string, error) {
	result := &Result{Proxy: proxy}
	result.Append(fmt.Sprintf("%s=ssh,%s,%d",
		GetString(proxy, "name"),
		GetString(proxy, "server"),
		GetInt(proxy, "port")))

	result.AppendIfPresent(`,username="%s"`, "username")
	result.AppendIfPresent(`,password="%s"`, "password")
	result.AppendIfPresent(`,private-key=%s`, "keystore-private-key")
	result.AppendIfPresent(`,idle-timeout=%s`, "idle-timeout")
	// Sub-Store 的字段名是 server-fingerprint;mihomo / 妙妙屋X 的节点里叫 host-key(公钥列表)。
	// 两者是同一个东西(known_hosts 去掉主机名那段),Surge 要求多把用逗号连起来写在一对引号里。
	if fp := GetString(proxy, "server-fingerprint"); fp != "" {
		result.Append(fmt.Sprintf(`,server-fingerprint="%s"`, fp))
	} else if keys := GetStringSlice(proxy, "host-key"); len(keys) > 0 {
		result.Append(fmt.Sprintf(`,server-fingerprint="%s"`, strings.Join(keys, ",")))
	}

	p.appendIPVersion(result, proxy)
	p.appendCommonOptions(result, proxy)

	return result.String(), nil
}

// Helper methods

// trustTunnel 输出 Surge 的 TrustTunnel 节点(上游 536bb1cd 起支持 h3)。
// 之前没有这个分支,trusttunnel 节点在 Surge 订阅里被当成不支持的类型丢掉。
func (p *SurgeProducer) trustTunnel(proxy Proxy) (string, error) {
	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=trust-tunnel,%s,%d",
		GetString(proxy, "name"), GetString(proxy, "server"), GetInt(proxy, "port")))
	result.AppendIfPresent(`,username="%v"`, "username")
	result.AppendIfPresent(`,password="%v"`, "password")
	// 上游这里还会写根级 headers(appendHeaders),我们这套 producer 尚未支持根级 headers,
	// 先跳过 —— 缺它只是少一个可选头,不影响节点能不能用。
	result.AppendIfPresent(",max-streams=%v", "max-streams")
	if GetString(proxy, "network") == "h3" {
		result.Append(",h3=true")
	}
	p.appendIPVersion(result, proxy)
	p.appendTLS(result, proxy)
	p.appendCommonOptions(result, proxy)
	return result.String(), nil
}

// masqueSurge 输出 Surge 的 MASQUE 节点(上游 6fff06f1,2026-09-03)。
func (p *SurgeProducer) masqueSurge(proxy Proxy) (string, error) {
	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=masque,%s,%d",
		GetString(proxy, "name"), GetString(proxy, "server"), GetInt(proxy, "port")))
	result.AppendIfPresent(`,username="%v"`, "username")
	result.AppendIfPresent(`,password="%v"`, "password")

	if IsPresent(proxy, "ports") {
		ports := strings.ReplaceAll(GetAnyString(proxy, "ports"), ",", ";")
		result.Append(fmt.Sprintf(`,port-hopping="%s"`, ports))
	}
	if IsPresent(proxy, "hop-interval") {
		result.Append(fmt.Sprintf(",port-hopping-interval=%s", GetAnyString(proxy, "hop-interval")))
	}

	p.appendIPVersion(result, proxy)
	p.appendTLS(result, proxy)
	p.appendCommonOptions(result, proxy)
	return result.String(), nil
}

func (p *SurgeProducer) appendIPVersion(result *Result, proxy Proxy) {
	if ipVer := GetString(proxy, "ip-version"); ipVer != "" {
		mappedVersion := ipVersions[ipVer]
		if mappedVersion == "" {
			mappedVersion = ipVer
		}
		result.Append(fmt.Sprintf(",ip-version=%s", mappedVersion))
	}
}

// appendCommonOptions 写各协议共用的参数,不含 udp-relay。
// udp-relay 只对 Shadowsocks / SOCKS5 / HTTP2 CONNECT / External 有意义(上游 4a1e069c),
// 其它协议(trojan / vmess / snell / anytls……)Surge 自己决定走不走 UDP,写了反而是多余参数。
func (p *SurgeProducer) appendCommonOptions(result *Result, proxy Proxy) {
	p.appendCommonOptionsUDP(result, proxy, false)
}

func (p *SurgeProducer) appendCommonOptionsUDP(result *Result, _ Proxy, udpRelay bool) {
	result.AppendIfPresent(`,no-error-alert=%v`, "no-error-alert")
	result.AppendIfPresent(`,tfo=%v`, "tfo")
	if udpRelay {
		result.AppendIfPresent(`,udp-relay=%v`, "udp")
	}
	result.AppendIfPresent(`,test-url=%s`, "test-url")
	result.AppendIfPresent(`,test-timeout=%d`, "test-timeout")
	result.AppendIfPresent(`,test-udp=%s`, "test-udp")
	result.AppendIfPresent(`,hybrid=%s`, "hybrid")
	result.AppendIfPresent(`,tos=%s`, "tos")
	result.AppendIfPresent(`,allow-other-interface=%s`, "allow-other-interface")
	result.AppendIfPresent(`,interface=%s`, "interface-name")
	result.AppendIfPresent(`,interface=%s`, "interface")
	result.AppendIfPresent(`,block-quic=%s`, "block-quic")
	result.AppendIfPresent(`,underlying-proxy=%s`, "underlying-proxy")
}

func (p *SurgeProducer) appendTLS(result *Result, _ Proxy) {
	result.AppendIfPresent(`,tls=%v`, "tls")
	result.AppendIfPresent(`,server-cert-fingerprint-sha256=%s`, "tls-fingerprint")

	// SNI - compatible with both SubStore's "sni" and miaomiaowu's "servername"
	if sni := GetSNI(result.Proxy); sni != "" {
		result.Append(fmt.Sprintf(",sni=%s", sni))
	}

	// server-cert-verify-name:证书校验用的名字与 SNI 分开(上游 cfdcc035,2026-07-18)。
	// 节点字段是 name-cert-verify;之前没输出,自建证书 + 非同名 SNI 的场景在 Surge 上会校验失败。
	if v := GetString(result.Proxy, "name-cert-verify"); v != "" {
		result.Append(fmt.Sprintf(",server-cert-verify-name=%s", v))
	}

	// ALPN - 数组逗号拼接 + 引号（对齐 Sub-Store：alpn="h2,http/1.1"），所有 TLS 协议统一输出
	if alpn := GetStringSlice(result.Proxy, "alpn"); len(alpn) > 0 {
		result.Append(fmt.Sprintf(`,alpn="%s"`, strings.Join(alpn, ",")))
	}

	result.AppendIfPresent(`,skip-cert-verify=%v`, "skip-cert-verify")
}

func (p *SurgeProducer) appendShadowTLS(result *Result, proxy Proxy) {
	if IsPresent(proxy, "shadow-tls-password") {
		result.Append(fmt.Sprintf(",shadow-tls-password=%s", GetString(proxy, "shadow-tls-password")))
		result.AppendIfPresent(`,shadow-tls-version=%d`, "shadow-tls-version")
		result.AppendIfPresent(`,shadow-tls-sni=%s`, "shadow-tls-sni")
		result.AppendIfPresent(`,udp-port=%d`, "udp-port")
	} else if GetString(proxy, "plugin") == "shadow-tls" {
		if pluginOpts := GetMap(proxy, "plugin-opts"); pluginOpts != nil {
			if password := GetString(pluginOpts, "password"); password != "" {
				result.Append(fmt.Sprintf(",shadow-tls-password=%s", password))
				if host := GetString(pluginOpts, "host"); host != "" {
					result.Append(fmt.Sprintf(",shadow-tls-sni=%s", host))
				}
				if version := GetInt(pluginOpts, "version"); version > 0 {
					if version < 2 {
						// Note: version < 2 is not supported, but we don't error here
						// to match JS behavior which just doesn't add the version field
					} else {
						result.Append(fmt.Sprintf(",shadow-tls-version=%d", version))
					}
				}
				result.AppendIfPresent(`,udp-port=%d`, "udp-port")
			}
		}
	}
}

func (p *SurgeProducer) handleTransport(result *Result, proxy Proxy, includeUnsupported bool) error {
	if !IsPresent(proxy, "network") {
		return nil
	}

	network := GetString(proxy, "network")
	if network == "ws" {
		result.Append(",ws=true")
		if wsOpts := GetMap(proxy, "ws-opts"); wsOpts != nil {
			if path := GetString(wsOpts, "path"); path != "" {
				result.Append(fmt.Sprintf(",ws-path=%s", path))
			}
			if headers := GetMap(wsOpts, "headers"); headers != nil {
				var headerParts []string
				for k, v := range headers {
					headerParts = append(headerParts, fmt.Sprintf("%s:\"%v\"", k, v))
				}
				if len(headerParts) > 0 {
					result.Append(fmt.Sprintf(",ws-headers=%s", strings.Join(headerParts, "|")))
				}
			}
		}
	} else if network == "http" && includeUnsupported {
		// Include unsupported: network http -> tcp
	} else if network == "tcp" && IsPresent(proxy, "reality-opts") {
		return fmt.Errorf("reality is unsupported")
	} else if network != "" && network != "tcp" {
		return fmt.Errorf("network %s is unsupported", network)
	}

	return nil
}


// surgeVmessEncryptValues 镜像 JS formatSurgeVmessEncryptMethod 的支持值。
var surgeVmessEncryptValues = []string{"aes-128-gcm", "chacha20-poly1305"}

// surgeFormatVmessEncryptMethod 镜像 JS 的 formatSurgeVmessEncryptMethod。
//
// 返回空串表示**不输出**这个字段(JS 里是 undefined):归一后是 auto 就交给 Surge
// 自己挑。命中 chacha20-poly1305 时换成 Surge 用的 ietf 拼法。
func surgeFormatVmessEncryptMethod(security string) string {
	normalized := strings.ToLower(strings.TrimSpace(security))
	const fallback = "auto"
	if normalized == "" {
		normalized = fallback
	}
	if alias, ok := clashVmessSecurityAliases[normalized]; ok {
		normalized = alias
	}
	matched := ""
	for _, v := range surgeVmessEncryptValues {
		if v == normalized {
			matched = v
			break
		}
	}
	if matched == "" {
		// 白名单外一律按 auto 处理 —— 与 JS 的 normalizeVmessSecurity fallback 一致。
		return ""
	}
	if matched == "chacha20-poly1305" {
		return "chacha20-ietf-poly1305"
	}
	return matched
}
