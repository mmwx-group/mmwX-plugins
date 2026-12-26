package substore

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// 按客户端选择下发哪些协议。
//
// 这里提供两样东西:各客户端支持哪些协议(页面据此置灰),以及把不下发的协议从节点里去掉的函数。
// 去掉节点时连同引用一起处理 —— 分组成员、规则、链式代理的前置;只删节点会让 mihomo 拒载整份配置,
// 或者让流量绕过前置、悄悄直连。

// DeliverableProtocols 可以按客户端选择的协议,值与节点的 type 一致。
// Tailscale / EasyTier 是组网节点,不在此列;不在表里的 type 一律不受影响。
var DeliverableProtocols = []string{
	"ss", "ssr", "vmess", "vless", "trojan", "hysteria2", "tuic", "anytls",
	"snell", "mieru", "miu", "naive", "xwan", "wireguard", "ssh", "socks5", "http",
}

// DeliverableClients 可以选择协议的客户端。clash 指 mihomo 系(Clash Verge、FlClash 等)。
var DeliverableClients = []string{
	"meowx", "clash", "stash", "shadowrocket", "surge", "loon", "qx", "egern", "surfboard", "sing-box", "v2ray",
}

// unsupportedProtocols 客户端不认的协议:对应的 producer 遇到会跳过(测试逐格核对)。
// meowx 与 clash 拿的是原样 YAML、不经 producer,不在这里判断。
var unsupportedProtocols = map[string][]string{
	"stash":        {"miu", "xwan"},
	"shadowrocket": {"naive", "xwan"},
	"surge":        {"ssr", "mieru", "miu", "naive", "xwan", "wireguard"},
	"loon":         {"tuic", "miu", "naive", "xwan", "ssh"},
	"qx":           {"tuic", "snell", "miu", "naive", "xwan", "wireguard", "ssh"},
	"egern":        {"mieru", "miu", "naive", "xwan"},
	"surfboard":    {"ssr", "mieru", "miu", "naive", "xwan", "wireguard", "ssh"},
	"sing-box":     {"ssr", "mieru", "miu", "xwan"},
	"v2ray":        {"snell"},
}

// UnsupportedProtocols 返回该客户端不认的协议(副本)。
func UnsupportedProtocols(client string) []string {
	return append([]string{}, unsupportedProtocols[client]...)
}

// ProtocolOf 把节点的 type 归一成 DeliverableProtocols 里的写法。
func ProtocolOf(proxyType string) string {
	t := strings.ToLower(strings.TrimSpace(proxyType))
	switch t {
	case "shadowsocks":
		return "ss"
	case "hy2":
		return "hysteria2"
	case "socks":
		return "socks5"
	case "https":
		return "http"
	}
	return t
}

func protocolSet(protocols []string) map[string]bool {
	set := make(map[string]bool, len(protocols))
	for _, p := range protocols {
		if p = ProtocolOf(p); p != "" {
			set[p] = true
		}
	}
	return set
}

// excludeItem 一个节点里与取舍有关的字段。
type excludeItem struct{ name, typ, dialer string }

// planProtocolExclusion 决定哪些节点要去掉:协议被排除的,以及前置(dialer-proxy)因此没了的 ——
// 前置是节点时看它在不在,是分组时看它是不是一个成员都不剩。逐轮推到不再变化。
func planProtocolExclusion(items []excludeItem, groups map[string][]string, excluded map[string]bool) []bool {
	drop := make([]bool, len(items))
	any := false
	for i, it := range items {
		if excluded[ProtocolOf(it.typ)] {
			drop[i], any = true, true
		}
	}
	for changed := any; changed; {
		changed = false
		gone := goneNames(items, drop)
		for again := true; again; {
			again = false
			for name, members := range groups {
				if gone[name] || len(members) == 0 {
					continue
				}
				alive := false
				for _, m := range members {
					if !gone[m] {
						alive = true
						break
					}
				}
				if !alive {
					gone[name], again = true, true
				}
			}
		}
		for i, it := range items {
			if !drop[i] && it.dialer != "" && gone[it.dialer] {
				drop[i], changed = true, true
			}
		}
	}
	return drop
}

// goneNames 去掉之后不再存在的节点名。重名节点只要还留着一个就不算。
func goneNames(items []excludeItem, drop []bool) map[string]bool {
	gone := map[string]bool{}
	for i, it := range items {
		if drop[i] && it.name != "" {
			gone[it.name] = true
		}
	}
	for i, it := range items {
		if !drop[i] {
			delete(gone, it.name)
		}
	}
	return gone
}

// ExcludeProtocols 从节点列表里去掉指定协议,用于直接把节点注入 Surge / Loon / QX / sing-box 模板的输出。
// groups 是前置可能指向的动态分组(每项含 name 与 proxies),只用来判断前置还在不在,不改动。
func ExcludeProtocols(proxies, groups []map[string]any, protocols []string) []map[string]any {
	excluded := protocolSet(protocols)
	if len(excluded) == 0 {
		return proxies
	}
	items := make([]excludeItem, len(proxies))
	for i, p := range proxies {
		items[i].name, _ = p["name"].(string)
		items[i].typ, _ = p["type"].(string)
		items[i].dialer, _ = p["dialer-proxy"].(string)
	}
	members := make(map[string][]string, len(groups))
	for _, g := range groups {
		name, _ := g["name"].(string)
		switch list := g["proxies"].(type) {
		case []string:
			members[name] = list
		case []any:
			for _, m := range list {
				if s, ok := m.(string); ok {
					members[name] = append(members[name], s)
				}
			}
		}
	}
	drop := planProtocolExclusion(items, members, excluded)
	kept := make([]map[string]any, 0, len(proxies))
	for i, p := range proxies {
		if !drop[i] {
			kept = append(kept, p)
		}
	}
	return kept
}

// ExcludeProtocolsFromClashDoc 从 Clash 配置的顶层 mapping 里去掉指定协议的节点,返回去掉了几个。
//   - 前置因此没了的链式节点一起去掉;
//   - 分组里的名字一起去掉。分组因此一个节点都不剩时填 REJECT:填 DIRECT 会让本该走代理的流量直连。
//     靠 include-all / filter 取节点的分组同样判断;带 use(代理集合)的不填;
//   - 直接指向这些节点的规则去掉,由后面的规则接手;MATCH 没有后面的规则,改成 REJECT。
func ExcludeProtocolsFromClashDoc(doc *yaml.Node, protocols []string) int {
	excluded := protocolSet(protocols)
	if len(excluded) == 0 || doc == nil || doc.Kind != yaml.MappingNode {
		return 0
	}
	proxies := mapValue(doc, "proxies")
	if proxies == nil || proxies.Kind != yaml.SequenceNode {
		return 0
	}
	items := make([]excludeItem, len(proxies.Content))
	for i, n := range proxies.Content {
		items[i] = excludeItem{mergedScalar(n, "name"), mergedScalar(n, "type"), mergedScalar(n, "dialer-proxy")}
	}
	var groupNodes []*yaml.Node
	if gs := mapValue(doc, "proxy-groups"); gs != nil && gs.Kind == yaml.SequenceNode {
		for _, g := range gs.Content {
			if g = derefAliasNode(g); g != nil && g.Kind == yaml.MappingNode {
				groupNodes = append(groupNodes, g)
			}
		}
	}
	before := make([]groupNodesView, len(groupNodes))
	members := make(map[string][]string, len(groupNodes))
	for i, g := range groupNodes {
		before[i] = viewGroup(g)
		if !before[i].hasUse {
			members[before[i].name] = append(append([]string{}, before[i].listed...), before[i].included(items, nil)...)
		}
	}
	drop := planProtocolExclusion(items, members, excluded)
	removed := 0
	kept := make([]*yaml.Node, 0, len(proxies.Content))
	for i, n := range proxies.Content {
		if drop[i] {
			removed++
			continue
		}
		kept = append(kept, n)
	}
	if removed == 0 {
		return 0
	}
	proxies.Content = kept

	gone := goneNames(items, drop)
	for i, g := range groupNodes {
		v := before[i]
		left := make([]*yaml.Node, 0, len(v.listed))
		if v.list != nil {
			for _, ref := range v.list.Content {
				if r := derefAliasNode(ref); r != nil && r.Kind == yaml.ScalarNode && gone[r.Value] {
					continue
				}
				left = append(left, ref)
			}
		}
		touched := v.list != nil && len(left) != len(v.list.Content)
		if len(left) == 0 && !v.hasUse && len(members[v.name]) > 0 && len(v.included(items, drop)) == 0 {
			left = append(left, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "REJECT"})
			touched = true
		}
		if touched {
			setMapValue(g, "proxies", &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: left})
		}
	}

	excludeFromRules(mapValue(doc, "rules"), gone)
	if subs := mapValue(doc, "sub-rules"); subs != nil && subs.Kind == yaml.MappingNode {
		for i := 1; i < len(subs.Content); i += 2 {
			excludeFromRules(derefAliasNode(subs.Content[i]), gone)
		}
	}
	return removed
}

// groupNodesView 一个分组取节点的方式。
type groupNodesView struct {
	name                               string
	list                               *yaml.Node
	listed                             []string
	includeAll, hasUse                 bool
	filter, excludeFilter, excludeType string
}

func viewGroup(g *yaml.Node) groupNodesView {
	v := groupNodesView{
		name:   mergedScalar(g, "name"),
		list:   derefAliasNode(mergedValue(g, "proxies")),
		filter: mergedScalar(g, "filter"), excludeFilter: mergedScalar(g, "exclude-filter"), excludeType: mergedScalar(g, "exclude-type"),
		includeAll: mergedScalar(g, "include-all") == "true" || mergedScalar(g, "include-all-proxies") == "true",
		hasUse:     mergedScalar(g, "include-all-providers") == "true",
	}
	if use := derefAliasNode(mergedValue(g, "use")); use != nil && len(use.Content) > 0 {
		v.hasUse = true
	}
	if v.list != nil && v.list.Kind != yaml.SequenceNode {
		v.list = nil
	}
	if v.list != nil {
		for _, ref := range v.list.Content {
			if r := derefAliasNode(ref); r != nil && r.Kind == yaml.ScalarNode {
				v.listed = append(v.listed, r.Value)
			}
		}
	}
	return v
}

// included 靠 include-all 取到的节点名;drop 非 nil 时跳过已去掉的。
func (v groupNodesView) included(items []excludeItem, drop []bool) []string {
	if !v.includeAll {
		return nil
	}
	types := parseTypeList(v.excludeType)
	var names []string
	for i, it := range items {
		if (drop == nil || !drop[i]) && it.name != "" && !containsType(types, it.typ) {
			names = append(names, it.name)
		}
	}
	if v.filter != "" {
		names = applyFilterForGroup(v.name, names, v.filter)
	}
	if v.excludeFilter != "" {
		names = applyExcludeFilterForGroup(v.name, names, v.excludeFilter)
	}
	return names
}

func excludeFromRules(rules *yaml.Node, gone map[string]bool) {
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return
	}
	kept := rules.Content[:0:0]
	for _, item := range rules.Content {
		r := derefAliasNode(item)
		if r == nil || r.Kind != yaml.ScalarNode {
			kept = append(kept, item)
			continue
		}
		parts := splitRuleTopLevel(r.Value)
		kind := strings.ToUpper(strings.TrimSpace(parts[0]))
		switch {
		case (kind == "MATCH" || kind == "FINAL") && len(parts) > 1 && gone[strings.TrimSpace(parts[1])]:
			parts[1] = "REJECT"
			c := *r
			c.Anchor, c.Value = "", strings.Join(parts, ",")
			kept = append(kept, &c)
		case kind != "SUB-RULE" && len(parts) > 2 && gone[strings.TrimSpace(parts[2])]:
		default:
			kept = append(kept, item)
		}
	}
	rules.Content = kept
}

func mapValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return derefAliasNode(m.Content[i+1])
		}
	}
	return nil
}

// mergedValue 取键值,自身没有时看 YAML 合并键(<<)。
func mergedValue(m *yaml.Node, key string) *yaml.Node {
	if m = derefAliasNode(m); m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	if v := mapValue(m, key); v != nil {
		return v
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != "<<" {
			continue
		}
		for _, src := range mergeSources(m.Content[i+1]) {
			if v := mergedValue(src, key); v != nil {
				return v
			}
		}
	}
	return nil
}

func mergedScalar(m *yaml.Node, key string) string {
	if v := mergedValue(m, key); v != nil && v.Kind == yaml.ScalarNode {
		return v.Value
	}
	return ""
}

func setMapValue(m *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = value
			return
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}
