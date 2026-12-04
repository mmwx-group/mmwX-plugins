package substore

import (
	"fmt"
	"regexp"
	"strings"
)

// Surge / Surfboard 的节点名清洗(上游 2a173b88 sanitizeSurgeProxyName)。
//
// 行格式是 `名字=类型,参数...`,名字里的 = 和 , 会把整行切错;# ; // 在行首(或空白之后)
// 又会被当成注释,整行甚至后半行被吃掉。所以除了去掉 = ,,还要去掉出现在开头或空白后的 # ; //。
// 夹在字里的(JP#2、A;B、a//b)不是注释,保留。

// surgeNameCommentRegex 开头或空白后的一串 # ; //。空白按 JS 的 \s 算,含全角空格等 Unicode 空白。
var surgeNameCommentRegex = regexp.MustCompile(`(^|[\t\n\v\f\r\p{Z}\x{FEFF}])(?:[#;]|//)+`)

// SanitizeSurgeProxyName 返回 Surge / Surfboard 输出用的节点名。
// 策略组、规则、underlying-proxy 里引用节点时要用同一个函数换名,否则引用不到节点。
func SanitizeSurgeProxyName(name string) string {
	name = strings.NewReplacer("=", "", ",", "").Replace(name)
	name = surgeNameCommentRegex.ReplaceAllString(name, "$1")
	return strings.TrimSpace(name)
}

// surgeProxyOutputName 清洗后的名字;清洗完是空的(比如原名就是 #)按上游给一个 `类型 服务器:端口`。
func surgeProxyOutputName(proxy Proxy) string {
	if name := SanitizeSurgeProxyName(GetString(proxy, "name")); name != "" {
		return name
	}
	return fmt.Sprintf("%s %s:%s", GetString(proxy, "type"), GetString(proxy, "server"), GetAnyString(proxy, "port"))
}

// surgeRenameRulePolicy 规则的目标策略是改了名的节点时换成新名字(规则格式同 rewriteDanglingRulePolicy)。
func surgeRenameRulePolicy(rule string, rename map[string]string) string {
	if len(rename) == 0 {
		return rule
	}
	trimmed := strings.TrimSpace(rule)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return rule
	}
	parts := splitRuleTopLevel(rule)
	idx := 2
	switch strings.ToUpper(strings.TrimSpace(parts[0])) {
	case "FINAL", "MATCH":
		idx = 1
	}
	if len(parts) <= idx {
		return rule
	}
	newName, ok := rename[strings.TrimSpace(parts[idx])]
	if !ok {
		return rule
	}
	parts[idx] = newName
	return strings.Join(parts, ",")
}

// surgeReplaceUnderlying 把行里 underlying-proxy=原名 换成新名字;to 为空表示整项去掉。
// 写法与 appendSurgeParam 一致(带逗号的值加了引号)。
func surgeReplaceUnderlying(line, from, to string) string {
	old := ",underlying-proxy=" + surgeParamText(from)
	if to == "" {
		return strings.Replace(line, old, "", 1)
	}
	return strings.Replace(line, old, ",underlying-proxy="+surgeParamText(to), 1)
}
