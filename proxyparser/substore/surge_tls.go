package substore

import (
	"fmt"
	"regexp"
	"strings"
)

// Surge 的 client-fingerprint(上游 eb8c97a2)与 ech-config(上游 0b96a8fa)输出。

var (
	surgeFingerprintDigitsRegex = regexp.MustCompile(`([a-z])\d+$`)
	surgeFingerprintSplitRegex  = regexp.MustCompile(`[-_]`)
)

// surgeClientFingerprint 把 mihomo / 分享链接的指纹换成 Surge 认的四种:
// chrome / edge / android / 360 / qq → chromium-155,safari / ios → apple-26,
// firefox / golang / random 系 → auto;本来就是 auto / none / apple-26 / chromium-155 的原样输出,
// 其它认不出的不写。TUIC、Hysteria2、MASQUE 和 h3 传输走 QUIC,不写。
func surgeClientFingerprint(proxy Proxy) string {
	if GetString(proxy, "network") == "h3" {
		return ""
	}
	switch GetString(proxy, "type") {
	case "tuic", "hysteria2", "masque-surge":
		return ""
	}
	value, ok := proxy["client-fingerprint"].(string)
	if !ok {
		return ""
	}
	fp := strings.ToLower(strings.TrimSpace(value))
	switch fp {
	case "auto", "none", "apple-26", "chromium-155":
		return fp
	}
	family := surgeFingerprintSplitRegex.Split(strings.TrimPrefix(fp, "hello"), 2)[0]
	family = surgeFingerprintDigitsRegex.ReplaceAllString(family, "$1")
	switch family {
	case "chrome", "edge", "android", "360", "qq":
		return "chromium-155"
	case "safari", "ios":
		return "apple-26"
	case "firefox", "golang", "random", "randomized", "randomizedalpn", "randomizednoalpn":
		return "auto"
	}
	return ""
}

// mihomoECHEnabled 与 mihomo 解析 ech-opts.enable 的口径一致:布尔照用,整数非 0 为真,字符串不认。
func mihomoECHEnabled(v interface{}) bool {
	switch t := v.(type) {
	case bool:
		return t
	case int:
		return t != 0
	case int64:
		return t != 0
	case uint64:
		return t != 0
	case float64:
		return t == float64(int64(t)) && t != 0
	}
	return false
}

var inlineECHConfigRegex = regexp.MustCompile(`^([A-Za-z0-9+/]+|[A-Za-z0-9_-]+)(={0,2})$`)

// normalizeInlineECHConfigList 内联的 ECHConfigList(base64 或 base64url)→ 带 = 补位的标准 base64;
// 不是合法写法返回空串。
func normalizeInlineECHConfigList(v interface{}) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	m := inlineECHConfigRegex.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return ""
	}
	config, padding := m[1], m[2]
	paddingLength := (4 - len(config)%4) % 4
	if paddingLength == 3 || (padding != "" && len(padding) != paddingLength) {
		return ""
	}
	config = strings.NewReplacer("-", "+", "_", "/").Replace(config)
	return config + strings.Repeat("=", paddingLength)
}

// surgeECHConfig 节点开了 ECH(ech-opts.enable 为真)时返回要写的 ech-config。
// Surge 只收内联的 ECHConfigList,靠 DNS 查询的 ECH 写不出来:节点跳过,不能悄悄去掉 ECH 输出。
// REALITY 不走 ECH。
func surgeECHConfig(proxy Proxy) (string, error) {
	if proxy["reality-opts"] != nil {
		return "", nil
	}
	ech := GetMap(proxy, "ech-opts")
	if ech == nil || !mihomoECHEnabled(ech["enable"]) {
		return "", nil
	}
	config := normalizeInlineECHConfigList(ech["config"])
	if config == "" {
		return "", fmt.Errorf("Surge ECH requires an inline ECHConfigList in base64 or base64url")
	}
	return config, nil
}
