package substore

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// easyTierFields mihomo `type: easytier` 出站认的字段(https://wiki.metacubex.one/config/proxies/easytier/)。
// 末尾几个是本库通用处理(underlying-proxy → dialer-proxy)要用到的写法。
var easyTierFields = map[string]bool{
	"name": true, "type": true, "network-name": true, "network-secret": true, "hostname": true,
	"ipv4": true, "dhcp": true, "peers": true, "secure-mode": true, "local-private-key": true,
	"local-public-key": true, "listeners": true, "no-listener": true, "mapped-listeners": true,
	"exit-nodes": true, "proxy-networks": true, "instance-name": true, "state-dir": true, "udp": true,
	"accept-dns": true, "enable-exit-node": true, "enable-encryption": true, "encryption-algorithm": true,
	"private-mode": true, "latency-first": true, "disable-p2p": true, "enable-kcp-proxy": true,
	"disable-kcp-input": true, "enable-quic-proxy": true, "disable-quic-input": true, "mtu": true,
	"tld-dns-zone": true, "dialer-proxy": true, "interface-name": true, "routing-mark": true, "ip-version": true,
	"underlying-proxy": true,
}

// NormalizeEasyTier 校验并整理一个 EasyTier 组网节点(Clash / mihomo 写法),返回新的 Proxy,不改传入的。
//
// EasyTier 没有通用的分享链接,节点只有 Clash 写法一种来源,也只有 mihomo 能用。mihomo 遇到一个不合法的节点
// 就整份配置拒载,所以缺字段、写错的在这里报错,由调用方跳过(下发)或提示用户(导入)。
//
//   - 没有 server / port;network-name 必填;peers 与监听(listeners,或 no-listener: false)至少有一个;
//   - 只给了 local-private-key 的补上公钥(mihomo 要求成对),不成对的报错;
//   - 只留 mihomo 认的字段,另外保留 `_` 开头的内部字段(对外输出时由 producer 去掉)。
func NormalizeEasyTier(proxy Proxy) (Proxy, error) {
	out := make(Proxy, len(proxy))
	for k, v := range proxy {
		if v != nil && (easyTierFields[k] || strings.HasPrefix(k, "_")) {
			out[k] = v
		}
	}
	out["type"] = "easytier"

	if strings.TrimSpace(easyTierString(out["name"])) == "" {
		return nil, errors.New("缺少 name")
	}
	if strings.TrimSpace(easyTierString(out["network-name"])) == "" {
		return nil, errors.New("缺少 network-name(EasyTier 网络名)")
	}
	// 网络名 / 密钥全是数字时 YAML 会读成数字,mihomo 要字符串
	for _, k := range []string{"network-name", "network-secret", "hostname"} {
		if v, ok := out[k]; ok {
			out[k] = easyTierString(v)
		}
	}

	for _, k := range []string{"peers", "listeners", "mapped-listeners", "exit-nodes", "proxy-networks"} {
		v, ok := out[k]
		if !ok {
			continue
		}
		list := easyTierList(v)
		if len(list) == 0 {
			delete(out, k)
			continue
		}
		for _, item := range list {
			if err := checkEasyTierItem(k, item); err != nil {
				return nil, err
			}
		}
		out[k] = list
	}
	_, hasPeers := out["peers"]
	_, hasListeners := out["listeners"]
	if hasListeners {
		delete(out, "no-listener") // 两个不能同时启用;写了监听地址就是要监听
	}
	noListener, set := out["no-listener"].(bool)
	if !hasPeers && !hasListeners && !(set && !noListener) {
		return nil, errors.New("peers 和 listeners 至少要有一个")
	}

	if v, ok := out["ipv4"]; ok {
		s := strings.TrimSpace(easyTierString(v))
		if s == "" {
			delete(out, "ipv4")
		} else if p, err := netip.ParsePrefix(s); err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("ipv4 要写成带前缀的 IPv4,例如 10.144.0.2/24:%q", s)
		} else {
			out["ipv4"] = s
		}
	}
	return out, normalizeEasyTierKeys(out)
}

// normalizeEasyTierKeys 公私钥成对:只有私钥的补公钥。
func normalizeEasyTierKeys(p Proxy) error {
	priv := strings.TrimSpace(easyTierString(p["local-private-key"]))
	pub := strings.TrimSpace(easyTierString(p["local-public-key"]))
	if priv == "" {
		delete(p, "local-private-key")
		if pub != "" {
			return errors.New("只有 local-public-key,缺少 local-private-key")
		}
		delete(p, "local-public-key")
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(priv)
	if err != nil {
		return errors.New("local-private-key 不是 Base64")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return errors.New("local-private-key 不是 32 字节的 X25519 私钥")
	}
	want := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	if pub != "" && pub != want {
		return errors.New("local-public-key 与 local-private-key 不是一对")
	}
	p["local-private-key"], p["local-public-key"] = priv, want
	return nil
}

func checkEasyTierItem(field, item string) error {
	switch field {
	case "exit-nodes":
		if a, err := netip.ParseAddr(item); err != nil || !a.Is4() {
			return fmt.Errorf("exit-nodes 要填对端的虚拟 IPv4:%q", item)
		}
	case "proxy-networks":
		if p, err := netip.ParsePrefix(item); err != nil || !p.Addr().Is4() {
			return fmt.Errorf("proxy-networks 要填 IPv4 网段,例如 192.168.1.0/24:%q", item)
		}
	default: // peers / listeners / mapped-listeners
		if u, err := url.Parse(item); err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("%s 要写成 tcp://地址:端口 或 udp://地址:端口", field) // 不回显:里面可能带密钥参数
		}
	}
	return nil
}

func easyTierString(v interface{}) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// easyTierList 数组,或逗号 / 换行分隔的字符串;去空、去重。
func easyTierList(v interface{}) []string {
	var raw []string
	switch x := v.(type) {
	case []interface{}:
		for _, e := range x {
			raw = append(raw, easyTierString(e))
		}
	case []string:
		raw = x
	case string:
		raw = strings.FieldsFunc(x, func(r rune) bool { return r == ',' || r == '\n' })
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, s := range raw {
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
