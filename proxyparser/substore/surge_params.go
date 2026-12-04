package substore

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Surge / Surfboard 行内取值的引号与转义,以及 Surge 各协议共用的策略参数(上游 d0bf093c / 8edb26fe 的
// appendSurgePolicyParameters、appendPortHopping)。

// stripSurgeQuotes 去掉首尾空白,再去掉一对包裹整个值的引号(上游 stripSurgeQuotes)。
func stripSurgeQuotes(s string) string {
	t := strings.TrimSpace(s)
	if t != "" && (t[0] == '"' || t[0] == '\'') && t[len(t)-1] == t[0] {
		if len(t) == 1 {
			return ""
		}
		return t[1 : len(t)-1]
	}
	return t
}

// quoteSurgeValue 给值套一对双引号(先去掉原有的一对),不转义 —— Surge 自己的写法。
func quoteSurgeValue(s string) string {
	return `"` + stripSurgeQuotes(s) + `"`
}

// quoteProxyValue 套双引号并把 " 和 \ 转义(上游 utils.js 的 quoteProxyValue,bf6e39a0),
// 值里带逗号、引号、反斜杠也能原样读回。
func quoteProxyValue(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// surgeParamText 策略参数的取值:字符串里有逗号就加引号,否则原样;其余类型按 %v。
func surgeParamText(v interface{}) string {
	if s, ok := v.(string); ok {
		if strings.Contains(s, ",") {
			return quoteSurgeValue(s)
		}
		return s
	}
	return fmt.Sprint(v)
}

// appendSurgeParam 值为 nil 时不写。
func appendSurgeParam(result *Result, key string, v interface{}) {
	if v == nil {
		return
	}
	result.Append("," + key + "=" + surgeParamText(v))
}

// surgeHasNonBlank 非 nil 且转成字符串去掉空白后非空(上游 hasNonBlankValue)。
func surgeHasNonBlank(v interface{}) bool {
	return v != nil && strings.TrimSpace(fmt.Sprint(v)) != ""
}

var surgeTOSRegex = regexp.MustCompile(`(?i)^(?:\d+|0x[\da-f]+)$`)

// surgeCheckTOS tos 只能是 0–255 的整数(十进制或 0x 十六进制),否则 Surge 拒载整份配置,节点跳过。
func surgeCheckTOS(proxy Proxy) error {
	v := proxy["tos"]
	if v == nil {
		return nil
	}
	s := fmt.Sprint(v)
	if str, ok := v.(string); ok {
		s = stripSurgeQuotes(str)
	}
	if surgeTOSRegex.MatchString(s) {
		var n uint64
		var err error
		if strings.HasPrefix(strings.ToLower(s), "0x") {
			n, err = strconv.ParseUint(s[2:], 16, 64)
		} else {
			n, err = strconv.ParseUint(s, 10, 64)
		}
		if err == nil && n <= 255 {
			return nil
		}
	}
	return fmt.Errorf("Surge tos must be an integer between 0 and 255")
}

// surgeHasPortHopping 这一类节点会写 port-hopping(只有 HY2 / TUIC / MASQUE 有端口跳跃)。
func surgeHasPortHopping(proxy Proxy) bool {
	switch GetString(proxy, "type") {
	case "hysteria2", "tuic", "masque-surge":
		return surgeHasNonBlank(proxy["ports"])
	}
	return false
}

// surgeAppendPortHopping 写 port-hopping / port-hopping-interval(上游 appendPortHopping)。
// 空值不写;端口跳跃不能与 underlying-proxy 同时用,Surge 不收这种组合,节点跳过。
func surgeAppendPortHopping(result *Result, proxy Proxy) error {
	if surgeHasNonBlank(proxy["ports"]) {
		if u, ok := proxy["underlying-proxy"].(string); ok && stripSurgeQuotes(u) != "" {
			return fmt.Errorf("Surge port-hopping cannot be combined with underlying-proxy")
		}
		ports := strings.ReplaceAll(fmt.Sprint(proxy["ports"]), ",", ";")
		result.Append(fmt.Sprintf(`,port-hopping="%s"`, ports))
	}
	if surgeHasNonBlank(proxy["hop-interval"]) {
		result.Append(fmt.Sprintf(",port-hopping-interval=%v", proxy["hop-interval"]))
	}
	return nil
}

// surgeAnyMap 把 map[string]interface{} / map[string]string / map[interface{}]interface{} 统一成
// map[string]interface{}(链接解析出来的 headers 是 map[string]string)。
func surgeAnyMap(v interface{}) map[string]interface{} {
	switch m := v.(type) {
	case map[string]interface{}:
		return m
	case Proxy:
		return m
	case map[string]string:
		out := make(map[string]interface{}, len(m))
		for k, s := range m {
			out[k] = s
		}
		return out
	case map[interface{}]interface{}:
		out := make(map[string]interface{}, len(m))
		for k, s := range m {
			out[fmt.Sprint(k)] = s
		}
		return out
	}
	return nil
}

// surgeSortedKeys 按键名排序,保证同一份节点每次输出的请求头顺序一样。
func surgeSortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
