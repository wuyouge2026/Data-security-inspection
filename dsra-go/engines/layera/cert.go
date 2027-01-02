package layera

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"dsra-go/engines"
)

// ---------------------------------------------------------------------------
// 加密与证书检测器（移植自 Python cert_inspector.py A3 零依赖方案）
//
// 覆盖三类取证输入（均不发起网络连接）：
//  1. X.509 证书文件（PEM/DER）—— 简版 ASN.1 TLV 解析
//  2. TLS 握手记录文本（openssl s_client 输出）
//  3. x509 -text 导出文本
// 判定：证书过期/30 天预警、MD5/SHA1 弱签名、RSA<2048/EC<256 弱密钥、
// SSLv3/TLS1.0/1.1 弱协议、RC4/DES/3DES/MD5/NULL/EXPORT 弱套件。
// 判定挂接题项 3-6-1-002。
// ---------------------------------------------------------------------------

const (
	minRSABits     = 2048
	minECBits      = 256
	expiryWarnDays = 30
)

var weakSigKeywords = []string{"md5", "sha1", "dsa"}

func inWeakProtocols(p string) bool {
	switch p {
	case "sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1":
		return true
	}
	return false
}

var weakCipherKeywords = []string{"rc4", "3des", "des-cbc", "_des_", "md5", "null", "exp", "anon", "psk"}
var strongCipherKeywords = []string{"gcm", "chacha20", "poly1305"}

var ecCurveBits = map[string]int{
	"1.2.840.10045.3.1.7": 256, // prime256v1 / secp256r1
	"1.3.132.0.10":        256, // secp256k1
	"1.3.132.0.34":        384, // secp384r1
	"1.3.132.0.35":        521, // secp521r1
	"1.3.101.110":         253, // X25519
	"1.3.101.112":         253, // Ed25519
}

var sigAlgNames = map[string]string{
	"1.2.840.113549.1.1.4":  "md5WithRSAEncryption",
	"1.2.840.113549.1.1.5":  "sha1WithRSAEncryption",
	"1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
	"1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
	"1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
	"1.2.840.10045.4.3.2":   "ecdsa-with-SHA256",
	"1.2.840.10045.4.3.3":   "ecdsa-with-SHA384",
	"1.2.840.10045.4.3.4":   "ecdsa-with-SHA512",
}

var monthNames = map[string]int{
	"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
	"jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

// ---------------------------------------------------------------------------
// ASN.1 TLV 简版解析（DER）
// ---------------------------------------------------------------------------

// maxDERLength 单个 DER 对象合理上限（AUD-P2-02：长度域溢出钳制）。
const maxDERLength = 16 << 20 // 16MB

// maxTLSParseBytes TLS/证书文件输入上限（AUD 决策⑧：与 baseline.go 口径一致）。
const maxTLSParseBytes = 20 << 20 // 20MB

// readTLV 读取单个 TLV：返回 (tag, content, nextOffset)；失败返回 error。
func readTLV(data []byte, offset int) (byte, []byte, int, error) {
	if offset+2 > len(data) {
		return 0, nil, 0, fmt.Errorf("DER 数据越界")
	}
	tag := data[offset]
	first := data[offset+1]
	var length int
	var contentStart int
	if first&0x80 != 0 {
		n := int(first & 0x7F)
		if n == 0 || offset+2+n > len(data) {
			return 0, nil, 0, fmt.Errorf("非法的 DER 长度字段")
		}
		for i := 0; i < n; i++ {
			length = length<<8 | int(data[offset+2+i])
			// AUD-P2-02：多字节长度域累积溢出（如 9 字节 0xFF 回绕为负）会绕过
			// 下面的越界检查触发切片 panic——加单侧上限错制。
			if length > maxDERLength || length < 0 {
				return 0, nil, 0, fmt.Errorf("DER 长度域异常（疑似恶意构造）")
			}
		}
		contentStart = offset + 2 + n
	} else {
		length = int(first)
		contentStart = offset + 2
	}
	if contentStart+length > len(data) {
		return 0, nil, 0, fmt.Errorf("DER 内容越界")
	}
	return tag, data[contentStart : contentStart+length], contentStart + length, nil
}

// iterChildren 遍历 constructed 内容的直接子元素。
func iterChildren(content []byte, fn func(tag byte, child []byte) error) error {
	offset := 0
	for offset < len(content) {
		tag, child, next, err := readTLV(content, offset)
		if err != nil {
			return err
		}
		if err := fn(tag, child); err != nil {
			return err
		}
		offset = next
	}
	return nil
}

// parseOID OID 内容字节 → 点分十进制。
func parseOID(content []byte) (string, error) {
	if len(content) == 0 {
		return "", fmt.Errorf("空 OID")
	}
	first := content[0]
	var parts []string
	if first < 80 {
		parts = append(parts, fmt.Sprintf("%d", first/40), fmt.Sprintf("%d", first%40))
	} else {
		parts = append(parts, "2", fmt.Sprintf("%d", first-80))
	}
	val := 0
	for _, b := range content[1:] {
		val = val<<7 | int(b&0x7F)
		if b&0x80 == 0 {
			parts = append(parts, fmt.Sprintf("%d", val))
			val = 0
		}
	}
	return strings.Join(parts, "."), nil
}

// parseASN1Time UTCTime(0x17)/GeneralizedTime(0x18) → date；无效返回 nil。
func parseASN1Time(tag byte, raw []byte) *time.Time {
	text := strings.TrimSpace(string(raw))
	switch tag {
	case 0x17:
		if len(text) < 6 {
			return nil
		}
		yy, e1 := atoi2(text[:2])
		mm, e2 := atoi2(text[2:4])
		dd, e3 := atoi2(text[4:6])
		if e1 != nil || e2 != nil || e3 != nil {
			return nil
		}
		y := 2000 + yy
		if yy >= 50 {
			y = 1900 + yy
		}
		if !validCivilDate(y, mm, dd) {
			return nil
		}
		t := time.Date(y, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
		return &t
	case 0x18:
		if len(text) < 8 {
			return nil
		}
		y, e1 := strconv4(text[:4])
		mm, e2 := atoi2(text[4:6])
		dd, e3 := atoi2(text[6:8])
		if e1 != nil || e2 != nil || e3 != nil {
			return nil
		}
		if !validCivilDate(y, mm, dd) {
			return nil
		}
		t := time.Date(y, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
		return &t
	}
	return nil
}

func atoi2(s string) (int, error) {
	if len(s) < 2 || s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9' {
		return 0, fmt.Errorf("bad int")
	}
	return int(s[0]-'0')*10 + int(s[1]-'0'), nil
}

func strconv4(s string) (int, error) {
	if len(s) != 4 {
		return 0, fmt.Errorf("bad year")
	}
	v := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("bad year")
		}
		v = v*10 + int(c-'0')
	}
	return v, nil
}

// ---------------------------------------------------------------------------
// X.509 DER 解析（特征定位，不依赖严格位置索引）
// ---------------------------------------------------------------------------

type certInfo struct {
	notBefore *time.Time
	notAfter  *time.Time
	sigAlg    string
	keyType   string
	keyBits   int
	keyCurve  string
	subjectCN string
}

// parseCertificateDER 解析单张 X.509 证书 DER，提取判定所需字段。
func parseCertificateDER(der []byte) (certInfo, error) {
	info := certInfo{}
	tag, certContent, _, err := readTLV(der, 0)
	if err != nil {
		return info, err
	}
	if tag != 0x30 {
		return info, fmt.Errorf("不是 ASN.1 SEQUENCE（不是 X.509 证书）")
	}
	var tbsContent []byte
	first := true
	err = iterChildren(certContent, func(t byte, c []byte) error {
		if first {
			first = false
			if t != 0x30 {
				return fmt.Errorf("缺少 tbsCertificate")
			}
			tbsContent = c
		}
		return nil
	})
	if err != nil {
		return info, err
	}
	if tbsContent == nil {
		return info, fmt.Errorf("缺少 tbsCertificate")
	}

	var prevChildTags []byte
	_ = iterChildren(tbsContent, func(tag byte, content []byte) error {
		if tag != 0x30 {
			prevChildTags = append(prevChildTags, tag)
			return nil
		}
		var sub []struct {
			tag    byte
			content []byte
		}
		_ = iterChildren(content, func(t byte, c []byte) error {
			sub = append(sub, struct {
				tag    byte
				content []byte
			}{t, c})
			return nil
		})
		subTags := make([]byte, len(sub))
		for i, s := range sub {
			subTags[i] = s.tag
		}
		// validity：直接子元素恰好是两个时间类型
		if len(sub) == 2 && (sub[0].tag == 0x17 || sub[0].tag == 0x18) && (sub[1].tag == 0x17 || sub[1].tag == 0x18) {
			info.notBefore = parseASN1Time(sub[0].tag, sub[0].content)
			info.notAfter = parseASN1Time(sub[1].tag, sub[1].content)
			prevChildTags = append(prevChildTags, tag)
			return nil
		}
		// signatureAlgorithm：首个子元素为 OID，且位于 serial（INT）之后
		if len(sub) > 0 && sub[0].tag == 0x06 && info.sigAlg == "" && containsByte(prevChildTags, 0x02) {
			if oid, oerr := parseOID(sub[0].content); oerr == nil {
				info.sigAlg = oid
			}
			prevChildTags = append(prevChildTags, tag)
			return nil
		}
		// subjectPublicKeyInfo：SEQ{ SEQ(算法标识), BIT STRING(公钥) }
		if len(sub) > 0 && sub[0].tag == 0x30 && containsByte(subTags, 0x03) {
			var algOID, params, bitstring = "", []byte(nil), []byte(nil)
			hasBit := false
			_ = iterChildren(sub[0].content, func(t byte, c []byte) error {
				if t == 0x06 && algOID == "" {
					if oid, oerr := parseOID(c); oerr == nil {
						algOID = oid
					} else {
						algOID = "?"
					}
				} else if algOID == "" && len(algOID) == 0 {
					// 第一个子元素即算法标识（SEQ 结构），其内容为 OID
					if t == 0x30 {
						_ = iterChildren(c, func(t2 byte, c2 []byte) error {
							if t2 == 0x06 && algOID == "" {
								if oid, oerr := parseOID(c2); oerr == nil {
									algOID = oid
								}
							}
							return nil
						})
					}
				}
				if t == 0x03 {
					bitstring = c
					hasBit = true
				}
				return nil
			})
			// 参数：算法标识 SEQ 的第二个子元素
			_ = iterChildren(sub[0].content, func(t byte, c []byte) error {
				if t == 0x03 || t == 0x06 {
					return nil
				}
				params = c
				return nil
			})
			if !hasBit {
				for _, s := range sub {
					if s.tag == 0x03 {
						bitstring = s.content
						hasBit = true
					}
				}
			}
			info.keyType, info.keyBits, info.keyCurve = parsePublicKey(algOID, params, bitstring)
			prevChildTags = append(prevChildTags, tag)
			return nil
		}
		prevChildTags = append(prevChildTags, tag)
		return nil
	})

	// subject CN（可选，展示用）
	_ = iterChildren(tbsContent, func(tag byte, content []byte) error {
		if tag != 0x30 || info.subjectCN != "" {
			return nil
		}
		_ = iterChildren(content, func(rdnTag byte, rdnContent []byte) error {
			_ = iterChildren(rdnContent, func(nvTag byte, nvContent []byte) error {
				if info.subjectCN != "" {
					return nil
				}
				var parts [][2][]byte
				_ = iterChildren(nvContent, func(t byte, c []byte) error {
					parts = append(parts, [2][]byte{c, c})
					// 仅记录 tag+content 对：用闭包外结构重建
					return nil
				})
				_ = parts
				// 重新解析以拿到 tag/content 对
				var pairs []certTLV
				_ = iterChildren(nvContent, func(t byte, c []byte) error {
					pairs = append(pairs, certTLV{t, c})
					return nil
				})
				if len(pairs) == 2 && pairs[0].tag == 0x06 {
					if oid, oerr := parseOID(pairs[0].content); oerr == nil && oid == "2.5.4.3" {
						info.subjectCN = string(pairs[1].content)
					}
				}
				return nil
			})
			return nil
		})
		return nil
	})
	return info, nil
}

type certTLV struct {
	tag     byte
	content []byte
}

func containsByte(b []byte, v byte) bool {
	for _, x := range b {
		if x == v {
			return true
		}
	}
	return false
}

// parsePublicKey SubjectPublicKeyInfo → (类型, 位长, 曲线名)。
func parsePublicKey(algOID string, params, bitstring []byte) (string, int, string) {
	if algOID == "1.2.840.113549.1.1.1" { // rsaEncryption
		if len(bitstring) > 1 {
			_, seqContent, _, err := readTLV(bitstring, 1) // 跳过 unused-bits 字节
			if err == nil {
				bits := 0
				_ = iterChildren(seqContent, func(t byte, c []byte) error {
					if bits == 0 {
						stripped := c
						for len(stripped) > 0 && stripped[0] == 0x00 {
							stripped = stripped[1:]
						}
						if len(stripped) == 0 {
							stripped = c
						}
						bits = len(stripped) * 8
					}
					return nil
				})
				if bits > 0 {
					return "RSA", bits, ""
				}
			}
		}
		return "RSA", 0, ""
	}
	if algOID == "1.2.840.10045.2.1" { // id-ecPublicKey
		curveOID := ""
		if len(params) > 0 {
			if oid, err := parseOID(params); err == nil {
				curveOID = oid
			}
		}
		return "EC", ecCurveBits[curveOID], curveOID
	}
	name := algOID
	if v, ok := sigAlgNames[algOID]; ok {
		name = v
	}
	return name, 0, ""
}

// extractCertificates 从文件字节提取证书 DER 列表（PEM 多证书 / 原生 DER）。
func extractCertificates(raw []byte) [][]byte {
	text := latin1(raw)
	var ders [][]byte
	pemRe := regexp.MustCompile(`(?s)-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----`)
	for _, m := range pemRe.FindAllStringSubmatch(text, -1) {
		b64 := regexp.MustCompile(`\s+`).ReplaceAllString(m[1], "")
		if der, err := base64.StdEncoding.DecodeString(b64); err == nil {
			ders = append(ders, der)
		}
	}
	if len(ders) > 0 {
		return ders
	}
	if _, _, _, err := readTLV(raw, 0); err == nil {
		return [][]byte{raw}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 文本形态解析（握手记录 / x509 -text）
// ---------------------------------------------------------------------------

var (
	hsProtocolRe = regexp.MustCompile(`(?:Protocol\s*:\s*|New,\s*)(SSLv[23](?:\.\d)?|TLSv1(?:\.[0-3])?)`)
	hsCipherRe   = regexp.MustCompile(`(?:Cipher\s*:\s*|Cipher is\s+)([A-Za-z0-9\-_.]+)`)
	x509SigRe    = regexp.MustCompile(`Signature Algorithm:\s*(\S+)`)
	x509KeyBits  = regexp.MustCompile(`Public-Key:\s*\((\d+)\s*bit\)`)
	x509KeyAlg   = regexp.MustCompile(`Public Key Algorithm:\s*(\S+)`)
	x509OIDRe    = regexp.MustCompile(`ASN1 OID:\s*(\S+)`)
	x509DateRe   = regexp.MustCompile(`(Not Before|Not After):\s*([A-Za-z]{3})\s+(\d{1,2})\s+\d{2}:\d{2}:\d{2}\s+(\d{4})`)
)

type handshakeInfo struct {
	protocols []string
	ciphers   []string
}

func parseHandshakeText(text string) handshakeInfo {
	hs := handshakeInfo{}
	for _, m := range hsProtocolRe.FindAllStringSubmatch(text, -1) {
		hs.protocols = append(hs.protocols, strings.ToLower(m[1]))
	}
	// Python re.findall 带单捕获组时返回组内容（非全匹配）
	for _, m := range hsCipherRe.FindAllStringSubmatch(text, -1) {
		hs.ciphers = append(hs.ciphers, m[1])
	}
	return hs
}

type x509TextInfo struct {
	sigAlg    string
	notBefore *time.Time
	notAfter  *time.Time
	keyType   string
	keyBits   int
}

func parseX509Text(text string) x509TextInfo {
	info := x509TextInfo{}
	if m := x509SigRe.FindStringSubmatch(text); m != nil {
		info.sigAlg = m[1]
	}
	if m := x509KeyBits.FindStringSubmatch(text); m != nil {
		info.keyBits = atoiSafe(m[1])
		info.keyType = "RSA"
	}
	if m := x509KeyAlg.FindStringSubmatch(text); m != nil && strings.Contains(m[1], "ecPublicKey") {
		info.keyType = "EC"
		if m2 := x509OIDRe.FindStringSubmatch(text); m2 != nil {
			info.keyBits = ecCurveBits[m2[1]]
		}
	}
	for _, loc := range x509DateRe.FindAllStringSubmatchIndex(text, -1) {
		label := text[loc[2]:loc[3]]
		mon := strings.ToLower(text[loc[4]:loc[5]])
		day := atoiSafe(text[loc[6]:loc[7]])
		year := atoiSafe(text[loc[8]:loc[9]])
		mn, ok := monthNames[mon]
		if !ok {
			continue
		}
		t := time.Date(year, time.Month(mn), day, 0, 0, 0, 0, time.UTC)
		if strings.HasPrefix(label, "Not Before") {
			info.notBefore = &t
		} else {
			info.notAfter = &t
		}
	}
	return info
}

func atoiSafe(s string) int {
	v := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		v = v*10 + int(c-'0')
	}
	return v
}

// ---------------------------------------------------------------------------
// 判定
// ---------------------------------------------------------------------------

func worstOfList(verdicts []string) string {
	worst := engines.VerdictPass
	for _, v := range verdicts {
		worst = worstOf(worst, v)
	}
	return worst
}

// judgeCertificate 单证书三项判定：有效期 / 签名算法 / 公钥强度。
func judgeCertificate(info certInfo, label string, now time.Time) []CheckFinding {
	var findings []CheckFinding
	sigName := info.sigAlg
	if v, ok := sigAlgNames[sigName]; ok && sigName != "" {
		sigName = v
	} else if sigName == "" {
		sigName = ""
	}

	// 有效期
	if info.notAfter != nil {
		daysLeft := int(info.notAfter.Sub(now).Hours() / 24)
		na := info.notAfter.Format("2006-01-02")
		switch {
		case daysLeft < 0:
			findings = append(findings, finding("TLS-CERT-VALIDITY", "证书有效期", "3-6-1-002",
				engines.VerdictFail,
				fmt.Sprintf("%s 已于 %s 过期（过期 %d 天）", label, na, -daysLeft),
				"证书过期将导致接口/站点无法建立可信加密连接；建议配置自动续期（如 ACME）并纳入有效期监控。"))
		case daysLeft <= expiryWarnDays:
			findings = append(findings, finding("TLS-CERT-VALIDITY", "证书有效期", "3-6-1-002",
				engines.VerdictPartial,
				fmt.Sprintf("%s 将于 %s 到期（剩余 %d 天），请确认更新计划", label, na, daysLeft),
				"证书过期将导致接口/站点无法建立可信加密连接；建议配置自动续期（如 ACME）并纳入有效期监控。"))
		default:
			findings = append(findings, finding("TLS-CERT-VALIDITY", "证书有效期", "3-6-1-002",
				engines.VerdictPass,
				fmt.Sprintf("%s 有效期至 %s（剩余 %d 天）", label, na, daysLeft),
				"证书过期将导致接口/站点无法建立可信加密连接；建议配置自动续期（如 ACME）并纳入有效期监控。"))
		}
	} else {
		findings = append(findings, finding("TLS-CERT-VALIDITY", "证书有效期", "3-6-1-002",
			engines.VerdictNotFound, fmt.Sprintf("%s 未解析出有效期，请人工核对", label),
			"请人工核对证书有效期限。"))
	}

	// 签名算法
	if sigName != "" {
		weak := false
		for _, k := range weakSigKeywords {
			if strings.Contains(strings.ToLower(sigName), k) {
				weak = true
				break
			}
		}
		detail := fmt.Sprintf("%s 签名算法：%s", label, sigName)
		if weak {
			detail += "（弱哈希，已不安全）"
		}
		verdict := engines.VerdictPass
		advice := ""
		if weak {
			verdict = engines.VerdictFail
			advice = "MD5/SHA1 签名已可被构造碰撞攻击，建议更换为 SHA256 及以上签名算法的证书。"
		}
		findings = append(findings, finding("TLS-CERT-SIGALG", "证书签名算法", "3-6-1-002",
			verdict, detail, advice))
	} else {
		findings = append(findings, finding("TLS-CERT-SIGALG", "证书签名算法", "3-6-1-002",
			engines.VerdictNotFound, fmt.Sprintf("%s 未识别签名算法，请人工核对", label), ""))
	}

	// 公钥强度
	if info.keyBits > 0 {
		minBits := minECBits
		if info.keyType == "RSA" {
			minBits = minRSABits
		}
		if info.keyBits < minBits {
			findings = append(findings, finding("TLS-CERT-KEYLEN", "证书公钥强度", "3-6-1-002",
				engines.VerdictFail,
				fmt.Sprintf("%s %s 公钥 %d 位，低于 %d 位安全基线", label, info.keyType, info.keyBits, minBits),
				"建议 RSA≥2048 位（推荐 3072+）或 EC≥256 位（P-256 及以上）。"))
		} else {
			findings = append(findings, finding("TLS-CERT-KEYLEN", "证书公钥强度", "3-6-1-002",
				engines.VerdictPass,
				fmt.Sprintf("%s %s 公钥 %d 位，满足安全基线", label, info.keyType, info.keyBits), ""))
		}
	} else {
		kt := info.keyType
		if kt == "" {
			kt = "未知"
		}
		findings = append(findings, finding("TLS-CERT-KEYLEN", "证书公钥强度", "3-6-1-002",
			engines.VerdictNotFound,
			fmt.Sprintf("%s 公钥类型 %s，未能解析位长，请人工核对", label, kt), ""))
	}
	return findings
}

func finding(ruleID, ruleName, itemCode, verdict, detail, advice string) CheckFinding {
	return CheckFinding{
		RuleID: ruleID, RuleName: ruleName, ItemCode: itemCode,
		Verdict: verdict, VerdictLabel: VerdictLabel(verdict), Detail: detail, Advice: advice,
	}
}

// judgeHandshake 握手记录判定：协议版本 + 加密套件。
func judgeHandshake(protocols, ciphers []string) []CheckFinding {
	var findings []CheckFinding
	if len(protocols) > 0 {
		var weak []string
		for _, p := range protocols {
			if inWeakProtocols(p) {
				weak = append(weak, p)
			}
		}
		uniq := func(in []string) []string {
			seen := map[string]bool{}
			var out []string
			for _, s := range in {
				if !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
			return out
		}
		sorted := func(in []string) []string {
			out := append([]string(nil), in...)
			for i := 1; i < len(out); i++ {
				for j := i; j > 0 && out[j] < out[j-1]; j-- {
					out[j], out[j-1] = out[j-1], out[j]
				}
			}
			return out
		}
		if len(weak) > 0 {
			findings = append(findings, finding("TLS-PROTOCOL", "传输协议版本", "3-6-1-002",
				engines.VerdictFail,
				fmt.Sprintf("检测到弱协议协商：%s（当前记录版本：%s）",
					strings.Join(sorted(uniq(weak)), "、"), strings.Join(sorted(uniq(protocols)), "、")),
				"SSLv3/TLS1.0/TLS1.1 存在已知攻击（POODLE 等），建议服务端禁用旧版本协议，仅保留 TLS1.2+（推荐 TLS1.3）。"))
		} else {
			verdict := engines.VerdictPartial
			detail := fmt.Sprintf("协商协议版本：%s（建议升级启用 TLS 1.3）", strings.Join(sorted(uniq(protocols)), "、"))
			for _, p := range protocols {
				if strings.Contains(p, "tlsv1.3") {
					verdict = engines.VerdictPass
					detail = fmt.Sprintf("协商协议版本：%s（含 TLS 1.3）", strings.Join(sorted(uniq(protocols)), "、"))
					break
				}
			}
			findings = append(findings, finding("TLS-PROTOCOL", "传输协议版本", "3-6-1-002",
				verdict, detail, ""))
		}
	} else {
		findings = append(findings, finding("TLS-PROTOCOL", "传输协议版本", "3-6-1-002",
			engines.VerdictNotFound, "握手记录中未识别协议版本，请人工核对", ""))
	}

	if len(ciphers) > 0 {
		joined := strings.ToLower(strings.Join(ciphers, " "))
		var weakHits []string
		for _, k := range weakCipherKeywords {
			if strings.Contains(joined, k) {
				weakHits = append(weakHits, k)
			}
		}
		show := ciphers
		if len(show) > 5 {
			show = show[:5]
		}
		if len(weakHits) > 0 {
			findings = append(findings, finding("TLS-CIPHER", "加密套件强度", "3-6-1-002",
				engines.VerdictFail,
				fmt.Sprintf("检测到弱加密套件特征（%s）：%s", strings.Join(weakHits, "、"), strings.Join(show, "、")),
				"建议套件配置仅保留 AEAD 算法（AES-GCM / CHACHA20-POLY1305），禁用 RC4/3DES/CBC-SHA1/NULL/EXPORT。"))
		} else {
			strong := false
			for _, k := range strongCipherKeywords {
				if strings.Contains(joined, k) {
					strong = true
					break
				}
			}
			verdict := engines.VerdictPartial
			detail := fmt.Sprintf("加密套件：%s（未识别到 AEAD 强算法特征，请人工评估）", strings.Join(show, "、"))
			advice := "建议套件配置仅保留 AEAD 算法（AES-GCM / CHACHA20-POLY1305），禁用 RC4/3DES/CBC-SHA1/NULL/EXPORT。"
			if strong {
				verdict = engines.VerdictPass
				detail = fmt.Sprintf("加密套件为强算法：%s", strings.Join(show, "、"))
				advice = ""
			}
			findings = append(findings, finding("TLS-CIPHER", "加密套件强度", "3-6-1-002",
				verdict, detail, advice))
		}
	} else {
		findings = append(findings, finding("TLS-CIPHER", "加密套件强度", "3-6-1-002",
			engines.VerdictNotFound, "握手记录中未识别加密套件，请人工核对", ""))
	}
	return findings
}

// RunCheckTLS 对证书文件 / 握手记录 / x509 文本执行加密与证书检测
// （对齐 Python run_check_tls；无法识别时返回 UNKNOWN-TLS 结果）。
func RunCheckTLS(filePath string, now time.Time) *TechCheckResult {
	result := &TechCheckResult{CheckType: "encryption_tls", FileName: filepath.Base(filePath)}

	// AUD 决策⑧：接线时补输入限额（对齐 baseline.go maxParseBytes=20MB 口径）。
	if st, serr := os.Stat(filePath); serr != nil {
		result.FileError = fmt.Sprintf("文件不可读：%v", serr)
		return result
	} else if st.Size() > maxTLSParseBytes {
		result.FileError = fmt.Sprintf("文件过大（%d MB，上限 %d MB）", st.Size()>>20, maxTLSParseBytes>>20)
		return result
	}

	rawBytes, err := os.ReadFile(filePath)
	if err != nil {
		result.FileError = fmt.Sprintf("文件读取失败：%v", err)
		result.Findings = append(result.Findings, CheckFinding{
			RuleID: "FILE-ERR", RuleName: "文件读取", Verdict: engines.VerdictError,
			VerdictLabel: VerdictLabel(engines.VerdictError), Detail: result.FileError,
		})
		return result
	}
	sum := sha256.Sum256(rawBytes)
	result.FileHash = hex.EncodeToString(sum[:])
	raw := rawBytes

	// 形态 1：证书文件（PEM/DER）
	certs := extractCertificates(raw)
	if len(certs) > 0 {
		var parsed []certInfo
		for i, der := range certs {
			info, perr := parseCertificateDER(der)
			if perr != nil {
				result.Findings = append(result.Findings, CheckFinding{
					RuleID: "TLS-PARSE", RuleName: "证书解析", ItemCode: "3-6-1-002",
					Verdict: engines.VerdictError, VerdictLabel: VerdictLabel(engines.VerdictError),
					Detail: fmt.Sprintf("第 %d 张证书解析失败：%v，请人工核对", i+1, perr),
					Advice: "DER 结构异常或为非证书文件；可用 openssl x509 -text 人工核对。",
				})
				continue
			}
			parsed = append(parsed, info)
		}
		if len(parsed) > 0 {
			// 多证书（证书链）：每项判定取最差，明细列出各证书
			var order []string
			byRule := map[string][]CheckFinding{}
			for idx, info := range parsed {
				label := fmt.Sprintf("证书%d", idx+1)
				if info.subjectCN != "" {
					label = fmt.Sprintf("证书%d（CN=%s）", idx+1, info.subjectCN)
				}
				for _, f := range judgeCertificate(info, label, now) {
					if _, ok := byRule[f.RuleID]; !ok {
						order = append(order, f.RuleID)
					}
					byRule[f.RuleID] = append(byRule[f.RuleID], f)
				}
			}
			for _, ruleID := range order {
				group := byRule[ruleID]
				verdicts := make([]string, len(group))
				for i, f := range group {
					verdicts[i] = f.Verdict
				}
				var details []string
				seen := map[string]bool{}
				for _, f := range group {
					if !seen[f.Detail] {
						seen[f.Detail] = true
						details = append(details, f.Detail)
					}
				}
				merged := group[0]
				merged.Verdict = worstOfList(verdicts)
				merged.VerdictLabel = VerdictLabel(merged.Verdict)
				merged.Detail = strings.Join(details, "；")
				result.Findings = append(result.Findings, merged)
			}
			result.RuleSetNames = []string{"x509_certificate"}
			result.RuleSetVersion = "builtin-1.0.0"
			return result
		}
	}

	// 文本形态
	text := replaceInvalidUTF8(raw)
	hs := parseHandshakeText(text)
	xt := parseX509Text(text)
	if len(hs.protocols) > 0 || len(hs.ciphers) > 0 {
		result.Findings = append(result.Findings, judgeHandshake(hs.protocols, hs.ciphers)...)
		if xt.sigAlg != "" || xt.notAfter != nil || xt.keyBits > 0 {
			result.Findings = append(result.Findings, judgeCertificate(xtToCertInfo(xt), "握手附带证书", now)...)
		}
		result.RuleSetNames = []string{"tls_handshake"}
		result.RuleSetVersion = "builtin-1.0.0"
		return result
	}
	if xt.sigAlg != "" || xt.notAfter != nil || xt.keyBits > 0 {
		result.Findings = append(result.Findings, judgeCertificate(xtToCertInfo(xt), "证书", now)...)
		result.RuleSetNames = []string{"x509_text"}
		result.RuleSetVersion = "builtin-1.0.0"
		return result
	}

	result.Findings = append(result.Findings, CheckFinding{
		RuleID: "UNKNOWN-TLS", RuleName: "TLS 取证识别", ItemCode: "3-6-1-002",
		Verdict: engines.VerdictNotFound, VerdictLabel: VerdictLabel(engines.VerdictNotFound),
		Detail: "文件不是可识别的证书（PEM/DER）、握手记录或 x509 -text 文本",
		Advice: "可导出材料参考：openssl s_client -connect host:port 输出；" +
			"openssl x509 -in cert.pem -noout -text 输出；证书 PEM 原文件。",
	})
	return result
}

func xtToCertInfo(xt x509TextInfo) certInfo {
	return certInfo{sigAlg: xt.sigAlg, notBefore: xt.notBefore, notAfter: xt.notAfter,
		keyType: xt.keyType, keyBits: xt.keyBits}
}

// CertInspectEngine 层次 A 加密与证书检测引擎。
type CertInspectEngine struct{}

// Spec 引擎描述。
func (e *CertInspectEngine) Spec() engines.EngineSpec {
	return engines.EngineSpec{
		ID:           "tls_cert_scan",
		Layer:        engines.LayerA,
		Version:      "1.0.0",
		Capabilities: []string{"file_scan", "encryption_tls"},
		RulesDep:     []string{"tls_config"},
		RequiresAuth: false,
	}
}

// Run 执行检测（Target 为证书/握手记录文件路径）。
func (e *CertInspectEngine) Run(ctx engines.RunContext) (*engines.EngineResult, error) {
	res := RunCheckTLS(ctx.Target, time.Now())
	if ctx.Progress != nil {
		ctx.Progress(100, "tls check complete")
	}
	findings := make([]engines.Finding, 0, len(res.Findings))
	for _, f := range res.Findings {
		findings = append(findings, engines.Finding{
			RuleID: f.RuleID, ItemCode: f.ItemCode, Verdict: f.Verdict,
			Summary: f.RuleName, Detail: f.Detail,
		})
	}
	return &engines.EngineResult{
		EngineID: e.Spec().ID, Version: e.Spec().Version, Findings: findings,
	}, nil
}
