package substore

import (
	"fmt"
	"strings"
)

// tailscale Loon 的 Tailscale 节点(上游 Sub-Store 73d4ed1a 的 producer 部分):
//
//	名称=tailscale[,control-url="…"][,auth-key="…"][,hostname=..][,exit-node=..][,accept-routes=..][,accept-dns=..]
//	[,magic-dns=..][,path-mode=..][,mtu=..][,idle-session-timeout=..][,udp=..][,ip-mode=..][,block-quic=..]
//
// 字段名与 mihomo 的 tailscale 节点相同;exit-node 的 auto:any 写成 auto、空串写成 none(不用出口节点)。
// control-url / auth-key 一律加引号,其余带逗号或空白时加引号;空值(空串、false、0)的字符串选项不输出。
// 从前 Loon producer 没有 tailscale 分支,Tailscale 节点在 Loon 订阅里一律被跳过。
func (p *LoonProducer) tailscale(proxy Proxy) (string, error) {
	result := NewResult(proxy)
	result.Append(GetString(proxy, "name") + "=tailscale")

	exitNode := proxy["exit-node"]
	switch exitNode {
	case "auto:any":
		exitNode = "auto"
	case "":
		exitNode = "none"
	}
	for _, kv := range []struct {
		key string
		val interface{}
	}{{"control-url", proxy["control-url"]}, {"auth-key", proxy["auth-key"]}, {"hostname", proxy["hostname"]}, {"exit-node", exitNode}} {
		if !loonTruthy(kv.val) {
			continue
		}
		text := loonValueText(kv.val)
		if kv.key == "control-url" || kv.key == "auth-key" || strings.ContainsFunc(text, loonNeedsQuote) {
			text = `"` + text + `"`
		}
		result.Append(fmt.Sprintf(",%s=%s", kv.key, text))
	}
	for _, key := range []string{"accept-routes", "accept-dns", "magic-dns", "path-mode", "mtu", "idle-session-timeout", "udp"} {
		if v := proxy[key]; v != nil {
			result.Append(fmt.Sprintf(",%s=%s", key, loonValueText(v)))
		}
	}
	p.appendIPVersion(result, proxy)
	p.appendBlockQuic(result, proxy)
	return result.String(), nil
}
