package substore

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Loon XHTTP 的下行分离(download-settings)、XMUX(reuse-settings)与 ALPN,跟上游 Sub-Store
// 85948dcf(loon-xhttp.js:xhttp-download-* 一组选项、xhttp-xmux-* 与范围校验)、
// fbd4230c / 838bf242(ALPN 只留 http/1.1 / h2 / h3,按实际用的 HTTP 版本校验 XMUX)。

var (
	loonXhttpUnsignedToken = regexp.MustCompile(`^\+?\d+$`)
	loonXhttpSignedInteger = regexp.MustCompile(`^[+-]?\d+$`)
)

// loonXhttpPaddingFields / loonXhttpSessionFields / loonXhttpXmuxFields 上游 PADDING_FIELDS / SESSION_FIELDS / XMUX_FIELDS。
var (
	loonXhttpPaddingFields = [][2]string{
		{"padding-bytes", "x-padding-bytes"},
		{"padding-obfs-mode", "x-padding-obfs-mode"},
		{"padding-placement", "x-padding-placement"},
		{"padding-key", "x-padding-key"},
		{"padding-header", "x-padding-header"},
		{"padding-method", "x-padding-method"},
	}
	loonXhttpSessionFields = [][2]string{
		{"session-id-placement", "session-placement"},
		{"session-id-key", "session-key"},
	}
	loonXhttpXmuxFields = [][2]string{
		{"xmux-max-concurrency", "reuse-settings.max-concurrency"},
		{"xmux-max-connections", "reuse-settings.max-connections"},
		{"xmux-max-reuse-times", "reuse-settings.c-max-reuse-times"},
		{"xmux-http-max-requests", "reuse-settings.h-max-request-times"},
		{"xmux-http-max-reusable-secs", "reuse-settings.h-max-reusable-secs"},
		{"xmux-http-keepalive-secs", "reuse-settings.h-keep-alive-period"},
	}
	// loonXhttpDownloadFields 上游 DOWNLOAD_FIELDS:xhttp-download-<键> → download-settings 里的字段
	loonXhttpDownloadFields = [][2]string{
		{"server", "server"},
		{"port", "port"},
		{"host", "host"},
		{"path", "path"},
		{"alpn", "alpn"},
		{"over-tls", "tls"},
		{"sni", "servername"},
		{"skip-cert-verify", "skip-cert-verify"},
		{"tls-profile", "_loon_tls_profile"},
		{"tls-cert-sha256", "fingerprint"},
		{"tls-pubkey-sha256", "tls-pubkey-sha256"},
		{"public-key", "reality-opts.public-key"},
		{"short-id", "reality-opts.short-id"},
	}
)

// loonXhttpGet 按点分路径取值(上游 _.get);中间哪一层不是对象就返回 nil。
func loonXhttpGet(m map[string]interface{}, path string) interface{} {
	var cur interface{} = m
	for _, part := range strings.Split(path, ".") {
		mm := xhttpAnyMap(cur)
		if mm == nil {
			return nil
		}
		cur = mm[part]
	}
	return cur
}

// loonTruthy JS 的真值判断。
func loonTruthy(v interface{}) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0 && !math.IsNaN(x)
	}
	return true
}

// loonNumber 数值类型读成 float64;不是数值返回 false。
func loonNumber(v interface{}) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int8:
		return float64(x), true
	case int16:
		return float64(x), true
	case int32:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint:
		return float64(x), true
	case uint8:
		return float64(x), true
	case uint16:
		return float64(x), true
	case uint32:
		return float64(x), true
	case uint64:
		return float64(x), true
	case float32:
		return float64(x), true
	case float64:
		return x, true
	}
	return 0, false
}

// loonXhttpRangeToken 上游 parseUnsignedIntegerToken:可带 +、可有前导零,不超过 2^53-1。
func loonXhttpRangeToken(token string) (int64, bool) {
	token = strings.TrimSpace(token)
	if !loonXhttpUnsignedToken.MatchString(token) {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimPrefix(token, "+"), 10, 64)
	if err != nil || n > 1<<53-1 {
		return 0, false
	}
	return n, true
}

// loonXhttpRange 上游 parseNormalizedXhttpRangeBounds:整数或 "a-b"(a ≤ b),只认字符串和数字。
// allowZeroUpper 为 false 时上界(单个值即它本身)至少是 1,即上游的 normalizeXhttpPositiveRange。
func loonXhttpRange(v interface{}, allowZeroUpper bool) bool {
	text, ok := v.(string)
	if !ok {
		if _, isNumber := loonNumber(v); !isNumber {
			return false
		}
		text = loonValueText(v)
	}
	minUpper := int64(0)
	if !allowZeroUpper {
		minUpper = 1
	}
	parts := strings.Split(strings.TrimSpace(text), "-")
	switch len(parts) {
	case 1:
		n, ok := loonXhttpRangeToken(parts[0])
		return ok && n >= minUpper
	case 2:
		lower, ok1 := loonXhttpRangeToken(parts[0])
		upper, ok2 := loonXhttpRangeToken(parts[1])
		return ok1 && ok2 && upper >= minUpper && upper >= lower
	}
	return false
}

// loonXhttpInteger 上游 normalizeXhttpIntegerValue:安全整数(数字,或带可选正负号的整数字符串)。
func loonXhttpInteger(v interface{}) (int64, bool) {
	if text, ok := v.(string); ok {
		text = strings.TrimSpace(text)
		if !loonXhttpSignedInteger.MatchString(text) {
			return 0, false
		}
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil || n > 1<<53-1 || n < -(1<<53-1) {
			return 0, false
		}
		return n, true
	}
	if f, ok := loonNumber(v); ok && loonIsSafeInteger(f) {
		return int64(f), true
	}
	return 0, false
}

// loonSplitAlpn 上游 splitAlpn:String(value) 后按逗号拆开、去空白、去空项(列表先用逗号连起来)。
func loonSplitAlpn(v interface{}) []string {
	var text string
	switch x := v.(type) {
	case nil:
	case []string:
		text = strings.Join(x, ",")
	case []interface{}:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			if item != nil {
				parts = append(parts, loonValueText(item))
			} else {
				parts = append(parts, "")
			}
		}
		text = strings.Join(parts, ",")
	default:
		text = loonValueText(x)
	}
	var out []string
	for _, item := range strings.Split(text, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// loonHasRealityKey REALITY 有非空的 public-key。
func loonHasRealityKey(endpoint map[string]interface{}) bool {
	reality := xhttpAnyMap(endpoint["reality-opts"])
	return reality != nil && strings.TrimSpace(GetString(reality, "public-key")) != ""
}

// loonXhttpAlpnSettings 上游 getLoonXhttpAlpnSettings:alpn 只留 http/1.1 / h2 / h3(配了却一个都不剩报错);
// 再推出这一端实际用的 HTTP 版本:REALITY 是 h2;TLS(上行的 Trojan 一律算 TLS)时只配了一个就用它、否则 h2;
// 不加密时是 http/1.1,上行只配了 h3 报错(h3 必须有 TLS)。
func loonXhttpAlpnSettings(endpoint map[string]interface{}, isDownload bool) ([]string, string, error) {
	configured := loonSplitAlpn(endpoint["alpn"])
	var protocols []string
	for _, protocol := range configured {
		if protocol == "http/1.1" || protocol == "h2" || protocol == "h3" {
			protocols = append(protocols, protocol)
		}
	}
	if len(configured) > 0 && len(protocols) == 0 {
		field := "XHTTP alpn"
		if isDownload {
			field = "xhttp-download-alpn"
		}
		return nil, "", fmt.Errorf("Loon %s must include http/1.1, h2 or h3", field)
	}

	single := ""
	if len(protocols) == 1 {
		single = protocols[0]
	}
	if loonHasRealityKey(endpoint) {
		return protocols, "h2", nil
	}
	if tls := endpoint["tls"]; (!isDownload && GetString(endpoint, "type") == "trojan") || tls == true || tls == "true" {
		if single != "" {
			return protocols, single, nil
		}
		return protocols, "h2", nil
	}
	if !isDownload && single == "h3" {
		return nil, "", fmt.Errorf("Loon XHTTP upload with alpn=h3 requires TLS")
	}
	return protocols, "http/1.1", nil
}

// loonValidateXhttpXmux 上游 validateLoonXhttpXmux:上行 / 下行各自的 xmux-* 必须是合法的非负整数或范围
// (keepalive 是 ≥ -1 的整数);用 HTTP/2 之外的版本时 max-concurrency 与 max-connections 不能都为正。
// HTTP/3 的下行没写自己的 XMUX 时沿用上行那组,按沿用来的值检查。
func loonValidateXhttpXmux(opts, download map[string]interface{}, uploadVersion, downloadVersion string) error {
	if opts == nil {
		return nil
	}
	for _, ep := range []struct {
		prefix      string
		endpoint    map[string]interface{}
		httpVersion string
	}{{"", opts, uploadVersion}, {"download-", download, downloadVersion}} {
		if ep.endpoint == nil {
			continue
		}
		hasXmux := false
		for _, f := range loonXhttpXmuxFields {
			value := loonXhttpGet(ep.endpoint, f[1])
			if value == nil {
				continue
			}
			hasXmux = true
			if f[0] == "xmux-http-keepalive-secs" {
				if n, ok := loonXhttpInteger(value); !ok || n < -1 {
					return fmt.Errorf("Loon xhttp-%s%s must be an integer of at least -1", ep.prefix, f[0])
				}
			} else if !loonXhttpRange(value, true) {
				return fmt.Errorf("Loon xhttp-%s%s must be a non-negative integer or a valid non-negative integer range", ep.prefix, f[0])
			}
		}

		if ep.httpVersion == "h2" {
			continue
		}
		inherits := ep.prefix == "download-" && ep.httpVersion == "h3" && !hasXmux
		source, note := ep.endpoint, ""
		if inherits {
			source, note = opts, " (inherited from the upload)"
		}
		if loonXhttpRange(loonXhttpGet(source, "reuse-settings.max-concurrency"), false) &&
			loonXhttpRange(loonXhttpGet(source, "reuse-settings.max-connections"), false) {
			prefix := "xhttp-" + ep.prefix + "xmux"
			return fmt.Errorf("Loon %s-max-concurrency and %s-max-connections cannot both be positive for %s%s", prefix, prefix, ep.httpVersion, note)
		}
	}
	return nil
}

// loonXhttpDownloadOptions 校验 download-settings 并补成输出用的那份(上游 appendXhttp 的 download 分支):
// 服务器没写(或全是空白)沿用主连接;端口没写沿用主连接,必须是 1–65535 的整数;REALITY 必须有非空 public-key,
// 且不能同时写 over-tls=false、skip-cert-verify=true 或证书指纹;tls-profile 按下行自己的指纹推。
func loonXhttpDownloadOptions(proxy Proxy, download map[string]interface{}, protocols []string) (map[string]interface{}, error) {
	server := ""
	for _, v := range []interface{}{download["server"], proxy["server"]} {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			server = s
			break
		}
	}
	if server == "" {
		return nil, fmt.Errorf("Loon xhttp-download-server requires a server address")
	}

	portValue := download["port"]
	if portValue == nil {
		portValue = proxy["port"]
	}
	port, ok := loonXhttpInteger(portValue)
	if !ok || port < 1 || port > 65535 {
		return nil, fmt.Errorf("Loon xhttp-download-port must be an integer from 1 to 65535")
	}

	hasReality := loonHasRealityKey(download)
	if loonTruthy(download["reality-opts"]) && !hasReality {
		return nil, fmt.Errorf("Loon XHTTP download REALITY requires a non-blank public-key")
	}
	if tls := download["tls"]; hasReality && (tls == false || tls == "false") {
		return nil, fmt.Errorf("Loon XHTTP download REALITY conflicts with xhttp-download-over-tls=false")
	}
	fingerprint := download["fingerprint"]
	if fingerprint == nil {
		fingerprint = download["tls-fingerprint"]
	}
	pubkeyFingerprint := download["tls-pubkey-sha256"]
	skipCertVerify := download["skip-cert-verify"]
	if hasReality && (loonTruthy(fingerprint) || loonTruthy(pubkeyFingerprint) || skipCertVerify == true || skipCertVerify == "true") {
		return nil, fmt.Errorf("Loon XHTTP download REALITY conflicts with skip-cert-verify=true or TLS certificate fingerprints")
	}

	options := make(map[string]interface{}, len(download)+4)
	for k, v := range download {
		options[k] = v
	}
	options["server"] = strings.TrimSpace(server)
	options["port"] = port
	options["host"] = loonXhttpHost(download)
	options["alpn"] = nil
	if len(protocols) > 0 {
		options["alpn"] = strings.Join(protocols, ",")
	}
	if options["servername"] == nil {
		options["servername"] = download["sni"]
	}
	if hasReality {
		options["fingerprint"], options["tls-pubkey-sha256"], options["skip-cert-verify"] = nil, nil, nil
	} else {
		options["fingerprint"], options["tls-pubkey-sha256"], options["skip-cert-verify"] = fingerprint, pubkeyFingerprint, skipCertVerify
	}
	options["_loon_tls_profile"] = nil
	if profile := loonTLSProfile(Proxy(download)); profile != "" {
		options["_loon_tls_profile"] = profile
	}
	return options, nil
}

// loonXhttpHost 上游 getXhttpHost:host 优先,其次 headers 里的 Host(不分大小写,按名字排序取第一个)。
func loonXhttpHost(opts map[string]interface{}) interface{} {
	if opts == nil {
		return nil
	}
	if host := opts["host"]; host != nil {
		return host
	}
	for _, k := range loonSortedKeys(xhttpAnyMap(opts["headers"])) {
		if strings.EqualFold(k, "host") {
			return xhttpAnyMap(opts["headers"])[k]
		}
	}
	return nil
}
