package proxyparser

import (
	"strings"
	"testing"

	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

func surfboardFromLink(t *testing.T, link string) string {
	t.Helper()
	node, err := Parse(link)
	if err != nil {
		t.Fatalf("parse %s: %v", link, err)
	}
	out, err := substore.NewSurfboardProducer().Produce([]substore.Proxy{substore.Proxy(node)}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return out.(string)
}

// 上游 b90aab77「produces Surfboard VLESS from a RAW REALITY share link」。
func TestSurfboardVLESSRealityFromLink(t *testing.T) {
	key := strings.Repeat("A", 43)
	got := surfboardFromLink(t, "vless://"+surgeLinkUUID+"@192.0.2.1:443?type=raw&security=reality&pbk="+key+
		"&sid=0012&sni=sni.example.com&flow=xtls-rprx-vision#VLESS")
	want := "VLESS=vless,192.0.2.1,443,username=" + surgeLinkUUID + ",flow=xtls-rprx-vision,reality-public-key=" + key +
		",reality-short-id=0012,sni=sni.example.com,udp-relay=true"
	if got != want {
		t.Fatalf("\n got  %s\n want %s", got, want)
	}
}

// 链接里的 ws 请求头是 map[string]string,也要写出来。
func TestSurfboardVLESSWebSocketFromLink(t *testing.T) {
	got := surfboardFromLink(t, "vless://"+surgeLinkUUID+"@a.example.com:443?type=ws&security=tls&sni=a.example.com&path=%2Fws&host=cdn.example.com#WS")
	if !strings.Contains(got, ",ws=true,ws-path=/ws,ws-headers=Host:cdn.example.com,tls=true,") || !strings.Contains(got, ",sni=a.example.com") {
		t.Fatalf("got %s", got)
	}
}
