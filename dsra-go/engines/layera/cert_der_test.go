package layera

// cert_der_test.go —— AUD 决策⑧回归：畸形 DER 输入不再 panic（TLV 长度域
// 溢出钳制）。草稿映射属 services 层（depth.go runTLSCert），由
// services/depth_test.go 的 TestTLSCertScanDepthEngineMapping 覆盖。

import (
	"strings"
	"testing"
)

// TestReadTLVLengthOverflowClamped 9 字节 0xFF 长度域曾回绕为负触发切片 panic
//（审计实证：11 字节输入 `30 89 FF×9` → slice bounds out of range）。钳制后应返回错误。
func TestReadTLVLengthOverflowClamped(t *testing.T) {
	data := []byte{0x30, 0x89}
	for i := 0; i < 9; i++ {
		data = append(data, 0xFF)
	}
	_, _, _, err := readTLV(data, 0)
	if err == nil {
		t.Fatal("畸形 DER 长度域应返回错误而非 panic/越界")
	}
	if !strings.Contains(err.Error(), "长度域异常") {
		t.Errorf("错误应指向长度域异常: %v", err)
	}
}

// TestReadTLVFuzzStaysBounded 随机字节流逐段解析不得 panic（抽样 fuzz 循环）。
func TestReadTLVFuzzStaysBounded(t *testing.T) {
	rnd := uint32(0x9E3779B9)
	next := func() byte {
		rnd ^= rnd << 13
		rnd ^= rnd >> 17
		rnd ^= rnd << 5
		return byte(rnd)
	}
	for iter := 0; iter < 500; iter++ {
		n := int(next()%64) + 1
		data := make([]byte, n)
		for i := range data {
			data[i] = next()
		}
		offset := 0
		for offset < len(data) {
			_, content, nextOff, err := readTLV(data, offset)
			if err != nil {
				break
			}
			if len(content) < 0 || nextOff <= offset {
				t.Fatalf("readTLV 非法推进: offset=%d next=%d", offset, nextOff)
			}
			offset = nextOff
		}
	}
}
