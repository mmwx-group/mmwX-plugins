package proxyparser

import (
	"strings"
	"testing"

	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

const surgeLinkUUID = "4d3b5b46-36e4-4f1c-9d07-1c3b1d0f6a2e"

func surgeLineFromLink(t *testing.T, link string) string {
	t.Helper()
	node, err := Parse(link)
	if err != nil {
		t.Fatalf("parse %s: %v", link, err)
	}
	line, err := substore.NewSurgeProducer().ProduceOne(substore.Proxy(node), "", &substore.ProduceOptions{SurgeVLESS: true})
	if err != nil {
		t.Fatalf("produce %s: %v", link, err)
	}
	return line
}

// 上游「produces native Surge VLESS from a RAW REALITY share link」:链接解析出的 encryption=none 不写,
// fp 换成 Surge 的指纹写法。
func TestSurgeVLESSRealityFromLink(t *testing.T) {
	key := strings.Repeat("A", 43)
	got := surgeLineFromLink(t, "vless://"+surgeLinkUUID+"@192.0.2.1:443?type=raw&security=reality&pbk="+key+
		"&sid=0012&sni=sni.example.com&flow=xtls-rprx-vision&fp=chrome#RAW")
	want := "RAW=vless,192.0.2.1,443,username=" + surgeLinkUUID + ",flow=xtls-rprx-vision,reality-public-key=" + key +
		",reality-short-id=0012,sni=sni.example.com,client-fingerprint=chromium-155"
	if got != want {
		t.Fatalf("\n got  %s\n want %s", got, want)
	}
}

// 上游「produces Surge VLESS XHTTP from a share link without a mode」:链接解析出的 headers 是 map[string]string,
// extra 里的进阶参数照样写。
func TestSurgeVLESSXHTTPFromLink(t *testing.T) {
	got := surgeLineFromLink(t, "vless://"+surgeLinkUUID+"@example.com:443?type=xhttp&security=tls&sni=example.com"+
		"&path=%2Fpath%3Fa%3D1%2C2&host=cdn.example.com&extra=%7B%22xPaddingBytes%22%3A%2264-128%22%2C%22headers%22%3A%7B%22X-Test%22%3A%22v%22%7D%7D#XHTTP")
	for _, want := range []string{
		`,xhttp=true,xhttp-path="/path?a=1,2",xhttp-host=cdn.example.com,xhttp-padding-bytes=64-128,xhttp-headers="X-Test:"v""`,
		",tls=true,sni=example.com",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("缺 %s:\n%s", want, got)
		}
	}
}

// 上游「maps share links to Surge client-fingerprint values」的 Trojan 部分。
func TestSurgeClientFingerprintFromTrojanLink(t *testing.T) {
	for fp, want := range map[string]string{"HelloChrome_120": "chromium-155", "HelloIOS_14": "apple-26", "golang": "auto"} {
		got := surgeLineFromLink(t, "trojan://secret@example.com:443?sni=example.com&fp="+fp+"#T")
		if !strings.Contains(got, ",client-fingerprint="+want) {
			t.Errorf("%s: %s", fp, got)
		}
	}
}
