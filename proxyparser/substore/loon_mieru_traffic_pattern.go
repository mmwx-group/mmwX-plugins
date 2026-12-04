package substore

import (
	"encoding/base64"
	"fmt"
	"unicode/utf8"
)

// Loon Mieru 的 traffic-pattern(上游 Sub-Store cf8c0bb9,mieru-traffic-pattern.js):值是 mieru TrafficPattern
// protobuf 的标准 Base64。写进 Loon 之前先校验 Base64 写法与 protobuf 结构,坏的整条跳过,免得 Loon 读不了整份配置。

// loonPBFields protobuf 消息里已知字段的类型:"varint" / "string",或嵌套消息的字段表。
type loonPBFields map[uint64]interface{}

var loonPBTwoVarints = loonPBFields{1: "varint", 2: "varint"}

// loonMieruTrafficPatternFields https://github.com/enfein/mieru/blob/v3.39.0/pkg/appctl/proto/base.proto#L133
var loonMieruTrafficPatternFields = loonPBFields{
	1: "varint", 2: "varint",
	3: loonPBTwoVarints,                                                              // TCPFragment
	4: loonPBFields{1: "varint", 2: "varint", 3: "varint", 4: "varint", 5: "string"}, // NoncePattern
	5: loonPBTwoVarints,                                                              // PaddingPattern
	6: loonPBTwoVarints,                                                              // LowEntropyPattern
}

func loonInvalidProtobuf(detail string) error {
	return fmt.Errorf("Invalid Loon Mieru traffic-pattern Protobuf: %s", detail)
}

// loonValidateProtobuf 逐个字段走一遍:已知字段核对 wire type,子消息递归、string 核对 UTF-8;
// 未知字段只跳过,group 只核对首尾配对。
func loonValidateProtobuf(b []byte, fields loonPBFields) error {
	offset := 0
	var groups []uint64

	// tag 与长度用之前都有上限检查,标量值只跳过
	readVarint := func() (uint64, error) {
		var value uint64
		for i := 0; i < 10 && offset < len(b); i++ {
			c := b[offset]
			offset++
			if i == 9 && c > 1 {
				break
			}
			value |= uint64(c&0x7f) << (7 * i)
			if c < 0x80 {
				return value, nil
			}
		}
		return 0, loonInvalidProtobuf("truncated or overflowing varint")
	}

	for offset < len(b) {
		tag, err := readVarint()
		if err != nil {
			return err
		}
		if tag < 8 || tag > 0xffffffff {
			return loonInvalidProtobuf("invalid field number")
		}
		fieldNumber, wireType := tag>>3, tag&7
		var field interface{}
		if len(groups) == 0 {
			field = fields[fieldNumber]
		}
		if field != nil {
			want := uint64(2)
			if field == "varint" {
				want = 0
			}
			if wireType != want {
				return loonInvalidProtobuf(fmt.Sprintf("unexpected wire type for field %d", fieldNumber))
			}
		}

		switch wireType {
		case 0:
			if _, err := readVarint(); err != nil {
				return err
			}
		case 1:
			offset += 8
		case 2:
			length, err := readVarint()
			if err != nil {
				return err
			}
			if length > uint64(len(b)-offset) {
				return loonInvalidProtobuf("truncated length-delimited field")
			}
			end := offset + int(length)
			value := b[offset:end]
			switch f := field.(type) {
			case string:
				if f == "string" && !utf8.Valid(value) {
					return loonInvalidProtobuf("invalid UTF-8 string")
				}
			case loonPBFields:
				if err := loonValidateProtobuf(value, f); err != nil {
					return err
				}
			}
			offset = end
		case 3:
			groups = append(groups, fieldNumber)
		case 4:
			if len(groups) == 0 || groups[len(groups)-1] != fieldNumber {
				return loonInvalidProtobuf("mismatched end group")
			}
			groups = groups[:len(groups)-1]
		case 5:
			offset += 4
		default:
			return loonInvalidProtobuf("invalid wire type")
		}
		if offset > len(b) {
			return loonInvalidProtobuf("truncated fixed-width field")
		}
	}
	if len(groups) > 0 {
		return loonInvalidProtobuf("unterminated group")
	}
	return nil
}

// loonMieruTrafficPattern 校验 traffic-pattern 并原样返回:必须是字符串、规范的标准 Base64(带补位、
// 没有多余的位和空白,解码再编码要一模一样),解出来是合法的 TrafficPattern protobuf。
func loonMieruTrafficPattern(v interface{}) (string, error) {
	text, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("Loon Mieru traffic-pattern must be standard Base64")
	}
	b, err := base64.StdEncoding.DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(b) != text {
		return "", fmt.Errorf("Loon Mieru traffic-pattern must be standard Base64")
	}
	if err := loonValidateProtobuf(b, loonMieruTrafficPatternFields); err != nil {
		return "", err
	}
	return text, nil
}
