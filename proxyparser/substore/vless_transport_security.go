package substore

import "strings"

// supportsVlessTransportSecurity 判断 VLESS 的「传输 + 安全层 + flow」组合能不能写成一行
// Surge / Surfboard 配置(镜像上游 producers/utils.js 的同名函数,b90aab77):
//   - WebSocket 不能配 REALITY;
//   - gRPC 必须有 TLS / REALITY,且不能带 flow;
//   - 带 flow(Vision)时:开了 VLESS Encryption 就不挑传输,否则必须是 TLS / REALITY 且不走 WebSocket / XHTTP。
//
// flow 的取值(只认 xtls-rprx-vision 系)由调用方自己校验,这里只看组合。
func supportsVlessTransportSecurity(proxy Proxy) bool {
	network := GetString(proxy, "network")
	flow := GetString(proxy, "flow")
	reality := proxy["reality-opts"] != nil
	secure := GetBool(proxy, "tls") || reality

	if network == "ws" && reality {
		return false
	}
	if network == "grpc" {
		return secure && flow == ""
	}
	if flow == "" {
		return true
	}
	return vlessEncrypted(proxy) || (secure && network != "ws" && network != "xhttp")
}

// vlessEncrypted 节点开了 VLESS Encryption(encryption 非空且不是 none)。
func vlessEncrypted(proxy Proxy) bool {
	enc := strings.TrimSpace(GetString(proxy, "encryption"))
	return enc != "" && enc != "none"
}
