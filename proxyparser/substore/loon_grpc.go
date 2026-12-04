package substore

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Loon 的 VLESS / VMess(AEAD)/ Trojan gRPC 传输,跟上游 Sub-Store 08b272c5(2026-11-29,loon-grpc.js + appendGrpc):
//
//	,transport=grpc,grpc-service-name=..,grpc-mode=gun|multi,grpc-mux-max-streams=1–16,host=<authority>,over-tls=..,alpn="h2"
//
// grpc-mode 取解析分享链接时记下的 grpc-opts._grpc-type,host 取 _grpc-authority;grpc-mux-max-streams 上游来自
// Loon 整行解析的 _loon_grpc_mux_max_streams,妙妙屋X 没有 Loon 整行解析器,节点上带了才输出。
// 从前这三种协议的 gRPC 节点在 Loon 订阅里一律报 network grpc is unsupported 被跳过。

var loonDigitsRegex = regexp.MustCompile(`^\d+$`)

// loonGrpcTLS gRPC 的 over-tls:写了 tls 用它,没写时有 REALITY 就算 TLS(上游 proxy.tls ?? Boolean(reality))。
// Trojan 一律算 TLS:上游只有 Loon 整行解析(over-tls=false)能产生不加密的 Trojan gRPC(h2c),
// Clash / 分享链接来的 Trojan 都在 lastParse 里被强制成 tls: true;妙妙屋X 的节点只有后两种来源。
func loonGrpcTLS(proxy Proxy) bool {
	if GetString(proxy, "type") == "trojan" {
		return true
	}
	if v, ok := proxy["tls"]; ok && v != nil {
		return v == true || v == "true"
	}
	return proxy["reality-opts"] != nil
}

// loonSafeUint 上游 parseSafeIntegerValue:只认纯数字(不带符号、不带小数),且不超过 2^53-1。
func loonSafeUint(v interface{}) (int64, bool) {
	text := loonValueText(v)
	if !loonDigitsRegex.MatchString(text) {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || n > 1<<53-1 {
		return 0, false
	}
	return n, true
}

// appendLoonGrpc 输出 gRPC 传输(上游 appendGrpc + getLoonGrpcSettings):
// grpc-mode 只认 gun / multi;alpn 只能是 h2;REALITY 必须同时有 public-key、sni 并开着 TLS;
// grpc-mux-max-streams 只能是 1–16 的整数。不满足的整条跳过。over-tls 与 alpn 在这里写,调用方不再重复输出。
func appendLoonGrpc(result *Result, proxy Proxy) error {
	alpn := strings.Join(loonAlpnList(proxy["alpn"]), ",")
	grpc := GetMap(proxy, "grpc-opts")
	var serviceName, mode, authority interface{}
	if grpc != nil {
		serviceName = grpc["grpc-service-name"]
		mode = grpc["_grpc-type"]
		authority = grpc["_grpc-authority"]
	}
	if mode != nil && mode != "gun" && mode != "multi" {
		return fmt.Errorf("Loon grpc-mode must be gun or multi")
	}
	if alpn != "" && alpn != "h2" {
		return fmt.Errorf("Loon gRPC alpn must be h2")
	}

	tls := loonGrpcTLS(proxy)
	if proxy["reality-opts"] != nil {
		publicKey := ""
		if reality := GetMap(proxy, "reality-opts"); reality != nil {
			publicKey = GetString(reality, "public-key")
		}
		if strings.TrimSpace(publicKey) == "" || strings.TrimSpace(GetSNI(proxy)) == "" || !tls {
			return fmt.Errorf("Loon gRPC REALITY requires a public-key, sni and TLS")
		}
	}

	var maxStreams interface{}
	if v, ok := proxy["_loon_grpc_mux_max_streams"]; ok && v != nil {
		n, ok := loonSafeUint(v)
		if !ok || n < 1 || n > 16 {
			return fmt.Errorf("Loon grpc-mux-max-streams must be 1–16")
		}
		maxStreams = n
	}

	result.Append(",transport=grpc")
	for _, kv := range []struct {
		key string
		val interface{}
	}{{"grpc-service-name", serviceName}, {"grpc-mode", mode}, {"grpc-mux-max-streams", maxStreams}, {"host", authority}} {
		if kv.val == nil {
			continue
		}
		text, err := loonFormatValue(kv.val, false)
		if err != nil {
			return err
		}
		result.Append(fmt.Sprintf(",%s=%s", kv.key, text))
	}
	result.Append(fmt.Sprintf(",over-tls=%t", tls))
	if alpn != "" {
		result.Append(`,alpn="` + alpn + `"`)
	}
	return nil
}
