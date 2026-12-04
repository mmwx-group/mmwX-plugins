package substore

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Loon 的 Snell(v4 / v5)与 VLESS / VMess(AEAD)/ Trojan 的 XHTTP 传输,跟上游 Sub-Store 92ea17c8(2026-11-19)。
// 从前 Loon producer 没有 snell 分支,Snell 节点一律被当成不支持的协议跳过,Loon 订阅里没有它们。

// loonXhttpFields Loon 的 xhttp-<键> → clash xhttp-opts 里的字段路径(上游 LOON_XHTTP_FIELDS,顺序照抄):
// 上行选项、xmux-*(reuse-settings.*),再是 download-*(download-settings.*,上游 85948dcf)。
var loonXhttpFields = func() [][2]string {
	fields := [][2]string{
		{"mode", "mode"},
		{"uplink-method", "uplink-http-method"},
		{"min-post-interval-ms", "sc-min-posts-interval-ms"},
		{"max-post-bytes", "sc-max-each-post-bytes"},
		{"uplink-data-placement", "uplink-data-placement"},
		{"uplink-data-key", "uplink-data-key"},
		{"uplink-chunk-size", "uplink-chunk-size"},
	}
	fields = append(fields, loonXhttpPaddingFields...)
	fields = append(fields, [2]string{"no-grpc-header", "no-grpc-header"})
	fields = append(fields, loonXhttpSessionFields...)
	fields = append(fields,
		[2]string{"session-id-table", "session-table"},
		[2]string{"session-id-length", "session-length"},
		[2]string{"seq-placement", "seq-placement"},
		[2]string{"seq-key", "seq-key"},
	)
	fields = append(fields, loonXhttpXmuxFields...)
	var download [][2]string
	download = append(download, loonXhttpDownloadFields...)
	download = append(download, loonXhttpXmuxFields...)
	download = append(download, loonXhttpPaddingFields...)
	download = append(download, loonXhttpSessionFields...)
	for _, f := range download {
		fields = append(fields, [2]string{"download-" + f[0], "download-settings." + f[1]})
	}
	return fields
}()

// loonValueText 选项值的文本:数字不出现科学计数法,布尔照写。
func loonValueText(v interface{}) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case float32:
		return strconv.FormatFloat(float64(x), 'f', -1, 32)
	default:
		return fmt.Sprint(x)
	}
}

// loonNeedsQuote 上游的 /[,\s]/:逗号或 JS 正则里的空白字符
// (JS 的 \s 比 Go 的 unicode.IsSpace 多 U+FEFF、少 U+0085)。
func loonNeedsQuote(r rune) bool {
	return r == ',' || r == '\uFEFF' || (unicode.IsSpace(r) && r != '\u0085')
}

// loonFormatValue Loon 选项值:带逗号 / 空白 / 空串(或要求加引号)时套双引号;
// 含双引号或换行的没法写进 Loon 的一行配置,报错跳过这个节点(上游 formatLoonValue)。
func loonFormatValue(v interface{}, quoted bool) (string, error) {
	text := loonValueText(v)
	if strings.ContainsAny(text, "\"\r\n") {
		return "", fmt.Errorf("unsupported characters in Loon option")
	}
	if quoted || text == "" || strings.ContainsFunc(text, loonNeedsQuote) {
		return `"` + text + `"`, nil
	}
	return text, nil
}

// snell Loon 只支持 Snell v4 / v5,混淆只有 http。
func (p *LoonProducer) snell(proxy Proxy) (string, error) {
	version := GetInt(proxy, "version")
	if version != 4 && version != 5 {
		v := "1"
		if IsPresent(proxy, "version") {
			v = loonValueText(proxy["version"])
		}
		return "", fmt.Errorf("Loon does not support Snell version %s", v)
	}
	psk := GetString(proxy, "psk")
	if psk == "" {
		return "", fmt.Errorf("missing Snell PSK")
	}
	obfs := GetMap(proxy, "obfs-opts")
	obfsMode := ""
	if obfs != nil {
		obfsMode = GetString(obfs, "mode")
	}
	if GetString(proxy, "plugin") != "" || (obfsMode != "" && obfsMode != "none" && obfsMode != "http") {
		return "", fmt.Errorf("Loon Snell only supports HTTP obfs")
	}
	quotedPSK, err := loonFormatValue(psk, true)
	if err != nil {
		return "", err
	}

	result := NewResult(proxy)
	result.Append(fmt.Sprintf("%s=snell,%s,%d,%s,version=%d",
		GetString(proxy, "name"),
		GetString(proxy, "server"),
		GetInt(proxy, "port"),
		quotedPSK,
		version))
	if obfsMode == "http" {
		result.Append(",obfs=http")
		for _, kv := range [][2]string{{"obfs-host", "host"}, {"obfs-uri", "path"}} {
			if v, ok := obfs[kv[1]]; ok && v != nil {
				text, err := loonFormatValue(v, false)
				if err != nil {
					return "", err
				}
				result.Append(fmt.Sprintf(",%s=%s", kv[0], text))
			}
		}
	}
	if IsPresent(proxy, "udp") {
		result.Append(fmt.Sprintf(",udp=%v", GetBool(proxy, "udp")))
	}
	p.appendBlockQuic(result, proxy)
	p.appendIPVersion(result, proxy)
	return result.String(), nil
}

// appendLoonXhttp transport=xhttp + path / host + alpn + xhttp-* 选项 + 其余请求头(上游 appendXhttp)。
// 下行分离(download-settings)写成 xhttp-download-* 一组(上游 85948dcf),带 plugin / shadow-tls 的拒绝;
// alpn 只留 http/1.1 / h2 / h3 并在这里写,调用方不再重复输出(上游 fbd4230c / 838bf242)。
func appendLoonXhttp(result *Result, proxy Proxy) error {
	xhttp := xhttpAnyMap(proxy["xhttp-opts"])
	var download map[string]interface{}
	if xhttp != nil {
		download = xhttpAnyMap(xhttp["download-settings"])
	}
	if download != nil && (loonTruthy(download["plugin"]) || loonTruthy(download["shadow-tls-opts"])) {
		return fmt.Errorf("Loon XHTTP download-settings do not support plugins")
	}
	protocols, httpVersion, err := loonXhttpAlpnSettings(proxy, false)
	if err != nil {
		return err
	}
	var downloadProtocols []string
	downloadVersion := ""
	if download != nil {
		if downloadProtocols, downloadVersion, err = loonXhttpAlpnSettings(download, true); err != nil {
			return err
		}
	}
	if err := loonValidateXhttpXmux(xhttp, download, httpVersion, downloadVersion); err != nil {
		return err
	}

	options := xhttp
	if download != nil {
		downloadOptions, err := loonXhttpDownloadOptions(proxy, download, downloadProtocols)
		if err != nil {
			return err
		}
		options = make(map[string]interface{}, len(xhttp))
		for k, v := range xhttp {
			options[k] = v
		}
		options["download-settings"] = downloadOptions
	}

	result.Append(",transport=xhttp")
	var path interface{}
	if xhttp != nil {
		path = xhttp["path"]
	}
	for _, kv := range []struct {
		key string
		val interface{}
	}{{"path", path}, {"host", loonXhttpHost(xhttp)}} {
		if kv.val == nil {
			continue
		}
		text, err := loonFormatValue(kv.val, false)
		if err != nil {
			return err
		}
		result.Append(fmt.Sprintf(",%s=%s", kv.key, text))
	}
	if len(protocols) > 0 {
		result.Append(`,alpn="` + strings.Join(protocols, ",") + `"`)
	}
	for _, f := range loonXhttpFields {
		v := loonXhttpGet(options, f[1])
		if v == nil {
			continue
		}
		text, err := loonFormatValue(v, f[0] == "download-alpn")
		if err != nil {
			return err
		}
		result.Append(fmt.Sprintf(",xhttp-%s=%s", f[0], text))
	}
	for _, h := range []struct {
		option  string
		headers map[string]interface{}
	}{{"xhttp-header", xhttpAnyMap(loonXhttpGet(xhttp, "headers"))}, {"xhttp-download-header", xhttpAnyMap(loonXhttpGet(download, "headers"))}} {
		for _, k := range loonSortedKeys(h.headers) {
			v := h.headers[k]
			if strings.EqualFold(k, "host") || v == nil {
				continue
			}
			text, err := loonFormatValue(k+": "+loonValueText(v), true)
			if err != nil {
				return err
			}
			result.Append(fmt.Sprintf(",%s=%s", h.option, text))
		}
	}
	return nil
}

// loonSortedKeys 按名字排序的键(请求头输出要稳定:JS 是对象插入顺序,Go map 无序)。
func loonSortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
