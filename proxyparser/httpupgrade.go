package proxyparser

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// HTTPUpgrade 传输(链接里的 type=httpupgrade、V2RayN JSON 的 net=httpupgrade)。
//
// mihomo 没有 httpupgrade 这种 network,写法是 network: ws + ws-opts.v2ray-http-upgrade: true;
// 各 producer(sing-box 的 httpupgrade、URI 的 type=httpupgrade、不支持的平台跳过)也都认这个标记。
// 原来原样存成 network: httpupgrade、不带 ws-opts,下发给 mihomo 的节点是坏的。
//
// 早数据跟上游 Sub-Store 一致:path 里的 ?ed=N(没有再看单独的 ed 参数)→
// v2ray-http-upgrade-fast-open: true,数值存在内部字段 _v2ray-http-upgrade-ed
// (clash 系输出前删掉,URI 输出时写回 path)。path 里的 ed 参数会被去掉,其余参数原样保留。
func httpUpgradeWSOpts(path, host, ed string) map[string]any {
	path, pathEd := extractPathEarlyData(path)
	if path == "" {
		path = "/"
	}
	opts := map[string]any{
		"path":               path,
		"v2ray-http-upgrade": true,
	}
	if host != "" {
		opts["headers"] = map[string]string{"Host": host}
	} else {
		opts["headers"] = map[string]string{}
	}
	if pathEd == "" && isNumericEarlyData(ed) {
		pathEd = ed
	}
	if pathEd != "" {
		opts["v2ray-http-upgrade-fast-open"] = true
		opts["_v2ray-http-upgrade-ed"] = pathEd
	}
	return opts
}

var earlyDataDigits = regexp.MustCompile(`^\d+$`)

// isNumericEarlyData 早数据长度必须是十进制非负整数(且不超过 JS 的安全整数,与上游一致)。
func isNumericEarlyData(v string) bool {
	if !earlyDataDigits.MatchString(v) {
		return false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return err == nil && n <= 1<<53-1
}

// extractPathEarlyData 对应上游 extractEarlyDataFromPath:path 的查询串里有 ed=<数字> 就取出来,
// 并去掉所有 ed 参数;ed 不是数字时 path 原样返回、ed 为空。
func extractPathEarlyData(path string) (string, string) {
	q := strings.Index(path, "?")
	if q == -1 {
		return path, ""
	}
	ed := ""
	var kept []string
	for _, part := range strings.Split(path[q+1:], "&") {
		if part == "" {
			continue
		}
		key, val, _ := strings.Cut(part, "=")
		if decodeQueryComponent(key) == "ed" {
			if ed == "" {
				ed = decodeQueryComponent(val)
			}
			continue
		}
		kept = append(kept, part)
	}
	if !isNumericEarlyData(ed) {
		return path, ""
	}
	if len(kept) > 0 {
		return path[:q] + "?" + strings.Join(kept, "&"), ed
	}
	return path[:q], ed
}

// decodeQueryComponent 按表单解码('+' 是空格),失败原样返回(对应上游 transport-path 的同名函数)。
func decodeQueryComponent(s string) string {
	if v, err := url.QueryUnescape(s); err == nil {
		return v
	}
	return s
}
