package proxyparser

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

const loonURITestUUID = "0f6f1d0e-3f45-4c1e-9b32-2f0b5c9a7e11"

// loonFromURI 分享链接一路解析到 Loon 的一行。
func loonFromURI(t *testing.T, uri string) (string, error) {
	t.Helper()
	node, err := Parse(uri)
	if err != nil {
		t.Fatalf("解析 %s: %v", uri, err)
	}
	return substore.NewLoonProducer().ProduceOne(substore.Proxy(node), "", nil)
}

// 上游 Sub-Store 08b272c5「converts VLESS gRPC share links to Loon」:serviceName / mode / authority 分别写成
// grpc-service-name / grpc-mode / host,SNI 写 sni=,没有 grpc-mux-max-streams。
func TestLoonVlessGrpcShareLink(t *testing.T) {
	out, err := loonFromURI(t, "vless://"+loonURITestUUID+"@example.com:443?type=grpc&security=tls&serviceName=%2Fedge%2FBridge&authority=authority.example.com&mode=multi&sni=sni.example.com&alpn=h2#VLESS")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		",transport=grpc,grpc-service-name=/edge/Bridge,grpc-mode=multi,host=authority.example.com,over-tls=true,alpn=\"h2\"",
		",sni=sni.example.com",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("缺 %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "grpc-mux-max-streams=") || strings.Contains(out, "tls-name=") {
		t.Fatalf("不该有 grpc-mux-max-streams / tls-name:\n%s", out)
	}

	// trojan:// 的 gRPC:Trojan 一律 TLS
	out, err = loonFromURI(t, "trojan://secret@example.com:443?type=grpc&serviceName=svc&sni=sni.example.com#T")
	if err != nil {
		t.Fatal(err)
	}
	if want := `T=trojan,example.com,443,"secret",transport=grpc,grpc-service-name=svc,over-tls=true`; !strings.HasPrefix(out, want) {
		t.Fatalf("Trojan gRPC:\n got  %s\n want 前缀 %s", out, want)
	}
}

// 上游 cf8c0bb9「round-trips Loon Hysteria 2 Gecko passwords that require Base64」:hy2:// / hysteria2:// 链接里
// gecko 密码含双引号或控制字符时写 gecko-password-base64;mierus:// 的 traffic-pattern 照写。
func TestLoonHysteria2GeckoAndMieruPatternShareLinks(t *testing.T) {
	for _, c := range []struct{ scheme, password string }{
		{"hy2", ` 密,"码" `},
		{"hysteria2", "control" + string(rune(9)) + "chars" + string(rune(10)) + string(rune(0))},
	} {
		out, err := loonFromURI(t, c.scheme+"://secret@hy2.example.com:443/?obfs=gecko&obfs-password="+url.QueryEscape(c.password)+"#Hy2")
		if err != nil {
			t.Fatal(err)
		}
		if want := ",gecko-password-base64=" + base64.StdEncoding.EncodeToString([]byte(c.password)); !strings.Contains(out, want) || strings.Contains(out, ",gecko-password=") {
			t.Fatalf("%s: 应写 %s:\n%s", c.scheme, want, out)
		}
	}

	out, err := loonFromURI(t, "mierus://user:pass@example.com?port=8443&protocol=TCP&traffic-pattern="+url.QueryEscape("CI+/AQ==")+"#URI")
	if err != nil {
		t.Fatal(err)
	}
	if want := `URI=mieru,example.com,8443,"user","pass",udp=true,traffic-pattern=CI+/AQ==`; out != want {
		t.Fatalf("\n got  %s\n want %s", out, want)
	}
}

// 上游 85948dcf「converts Loon VLESS Encryption and Vision through VLESS links」:vless:// 链接里的
// encryption=mlkem768x25519plus.… 拆成 encryption-mode / encryption-rtt / encryption-public-keys / encryption-padding,
// 开了 Encryption 的 Vision(含 xtls-rprx-vision-udp443)在 tcp / ws / http / xhttp 上都能输出。
func TestLoonVlessEncryptionShareLinks(t *testing.T) {
	keys := strings.Repeat("A", 43) + "." + strings.Repeat("B", 43)
	const padding = "100-128-128.75-0-111.50-0-3333"
	for _, c := range []struct{ network, mode, rtt string }{
		{"tcp", "native", "0rtt"},
		{"ws", "xorpub", "1rtt"},
		{"http", "random", "0rtt"},
		{"xhttp", "native", "1rtt"},
	} {
		encryption := "mlkem768x25519plus." + c.mode + "." + c.rtt + "." + padding + "." + keys
		out, err := loonFromURI(t, "vless://"+loonURITestUUID+"@example.com:443?type="+c.network+"&flow=xtls-rprx-vision-udp443&encryption="+encryption+"#Encrypted")
		if err != nil {
			t.Fatalf("%s: %v", c.network, err)
		}
		for _, want := range []string{",encryption-mode=" + c.mode, ",encryption-rtt=" + c.rtt, ",encryption-padding=" + padding, ",flow=xtls-rprx-vision-udp443"} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s: 缺 %s:\n%s", c.network, want, out)
			}
		}
		found := false
		for _, part := range strings.Split(out, ",") {
			found = found || part == "encryption-public-keys="+keys
		}
		if !found {
			t.Fatalf("%s: encryption-public-keys 应不加引号:\n%s", c.network, out)
		}
	}
}

// 上游 85948dcf / f01b6ad7「exports unquoted Loon VLESS Encryption public keys with independent XHTTP download」:
// vless:// 链接 extra 里的 downloadSettings 写成 xhttp-download-*;extra 里的请求头(解析成 map[string]string)也要写。
func TestLoonVlessXhttpDownloadShareLink(t *testing.T) {
	key := strings.Repeat("A", 43)
	extra := url.QueryEscape(`{"headers":{"X-Trace":"a"},"downloadSettings":{"address":"download.example.com","port":8443,"security":"tls"}}`)
	out, err := loonFromURI(t, "vless://"+loonURITestUUID+"@upload.example.com:443?type=xhttp&mode=stream-up&security=tls&encryption=mlkem768x25519plus.native.0rtt."+key+"&extra="+extra+"#Split")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		",xhttp-download-server=download.example.com,xhttp-download-port=8443,xhttp-download-over-tls=true",
		`,xhttp-header="X-Trace: a"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("缺 %s:\n%s", want, out)
		}
	}
	found := false
	for _, part := range strings.Split(out, ",") {
		found = found || part == "encryption-public-keys="+key
	}
	if !found {
		t.Fatalf("encryption-public-keys 应不加引号:\n%s", out)
	}
}
