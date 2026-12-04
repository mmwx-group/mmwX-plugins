package substore

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Loon 的 VLESS Encryption(上游 Sub-Store 85948dcf appendVlessEncryption,f01b6ad7 起 encryption-public-keys 不强制加引号):
// Xray 的 mlkem768x25519plus.<mode>.<rtt>[.<padding>…].<keys> 拆成
//
//	,encryption-mode=native|xorpub|random,encryption-rtt=0rtt|1rtt,encryption-public-keys=<keys>[,encryption-padding=<padding>]
//
// padding 是若干组「概率-最短-最长」,第一组必须是 100 且两个长度都 ≥35;每组概率 0–100、长度非负且最短 ≤ 最长。
// 从前 Loon producer 遇到非 none 的 encryption 一律报 VLESS encryption is not supported 跳过。

var loonVlessPaddingGroup = regexp.MustCompile(`^(-?\d+)-(-?\d+)-(-?\d+)$`)

// loonJSNumber 数字串按 JS 的 Number() 读成 float64(超出范围是 ±Inf,与 JS 一致)。
func loonJSNumber(s string) float64 {
	f, _ := strconv.ParseFloat(s, 64)
	return f
}

// loonIsSafeInteger JS 的 Number.isSafeInteger。
func loonIsSafeInteger(f float64) bool {
	return f == math.Trunc(f) && math.Abs(f) <= 1<<53-1
}

func appendLoonVlessEncryption(result *Result, encryption string) error {
	if encryption == "" || encryption == "none" {
		return nil
	}
	parts := strings.Split(encryption, ".")
	for len(parts) < 3 {
		parts = append(parts, "")
	}
	method, mode, rtt, settings := parts[0], parts[1], parts[2], parts[3:]
	keyIndex := -1
	for i, part := range settings {
		if !loonVlessPaddingGroup.MatchString(part) {
			keyIndex = i
			break
		}
	}
	if method != "mlkem768x25519plus" ||
		(mode != "native" && mode != "xorpub" && mode != "random") ||
		(rtt != "0rtt" && rtt != "1rtt") ||
		keyIndex < 0 || settings[keyIndex] == "" {
		return fmt.Errorf("Unsupported VLESS encryption format")
	}

	padding := settings[:keyIndex]
	for i, group := range padding {
		m := loonVlessPaddingGroup.FindStringSubmatch(group)
		probability, minLen, maxLen := loonJSNumber(m[1]), loonJSNumber(m[2]), loonJSNumber(m[3])
		if i == 0 && (probability != 100 || minLen < 35 || maxLen < 35) {
			return fmt.Errorf("Loon VLESS encryption-padding first group requires probability 100 and lengths of at least 35")
		}
		if probability < 0 || probability > 100 || minLen < 0 || minLen > maxLen || !loonIsSafeInteger(maxLen) {
			return fmt.Errorf("Loon VLESS encryption-padding requires probabilities from 0 to 100 and ordered non-negative integer bounds")
		}
	}

	publicKeys, err := loonFormatValue(strings.Join(settings[keyIndex:], "."), false)
	if err != nil {
		return err
	}
	result.Append(fmt.Sprintf(",encryption-mode=%s,encryption-rtt=%s", mode, rtt))
	result.Append(",encryption-public-keys=" + publicKeys)
	if len(padding) > 0 {
		text, err := loonFormatValue(strings.Join(padding, "."), false)
		if err != nil {
			return err
		}
		result.Append(",encryption-padding=" + text)
	}
	return nil
}
