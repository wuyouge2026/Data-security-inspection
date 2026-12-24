package layera

// scan_pdf.go —— WP1 敏感数据核验深度（对齐方案任务 WP1 / AC-001~003 / DFX-PERF-001）：
//   - PDF 文本流扫描（ledongthuc/pdf 纯 Go；解析失败降级 error finding，INV-1/INV-4）；
//     页数钳制 ≤500（DFX-PERF-001）；
//   - eml 扫描（标准库 net/mail + mime/multipart，正文 + 附件递归深度 ≤3）；
//   - 列指纹（blake2b-8）构建与反查命中（样例脱敏，INV-5）；
//   - validator 扩展：uscc（GB 32100-2015 校验位）、high_entropy（Shannon 熵 ≥3.5）。

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"net/mail"
	"os"
	"strings"

	"github.com/ledongthuc/pdf"
	"golang.org/x/crypto/blake2b"
)

const (
	pdfMaxPages     = 500          // DFX-PERF-001：页数钳制
	emlMaxDepth     = 3            // 附件递归深度 ≤3（AC-002）
	emlMaxPartBytes = 64 << 20     // 单 MIME 部分字节上限
	fingerprintMax  = 200 << 20    // 指纹反查文件上限（沿 MAX_PARSE_BYTES 口径）
)

// ---------------------------------------------------------------------------
// validator 扩展（AC-004）
// ---------------------------------------------------------------------------

// usccWeights 统一社会信用代码权重表（GB 32100-2015）。
var usccWeights = []int{1, 3, 1, 7, 9, 2, 6, 8, 4, 0, 5, 3, 11, 4, 9, 6, 8}

const usccCharset = "0123456789ABCDEFGHJKLMNPQRTUWXY"

// ValidateUSCC 18 位统一社会信用代码校验位（AC-004，GB 32100-2015）。
func ValidateUSCC(code string) bool {
	if len(code) != 18 {
		return false
	}
	sum := 0
	for i := 0; i < 17; i++ {
		idx := strings.IndexByte(usccCharset, code[i])
		if idx < 0 {
			return false
		}
		sum += idx * usccWeights[i]
	}
	checkIdx := sum % 31
	if checkIdx >= len(usccCharset) {
		return false
	}
	return usccCharset[checkIdx] == code[17]
}

// shannonEntropy 串的 Shannon 熵（bit/char）。
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := map[byte]int{}
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	ent := 0.0
	for _, f := range freq {
		p := float64(f) / n
		ent -= p * mathLog2(p)
	}
	return ent
}

func mathLog2(x float64) float64 { return math.Log2(x) }

// validateHighEntropy 高熵密钥串：长度 ≥32、字符类别 ≥3、熵 ≥3.5。
func validateHighEntropy(s string) bool {
	if len(s) < 32 {
		return false
	}
	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	classes := 0
	for _, b := range []bool{hasUpper, hasLower, hasDigit, hasSymbol} {
		if b {
			classes++
		}
	}
	if classes < 3 {
		return false
	}
	return shannonEntropy(s) >= 3.5
}

// ---------------------------------------------------------------------------
// PDF 扫描（AC-001；DFX-PERF-001 页数钳制；INV-4 降级）
// ---------------------------------------------------------------------------

// scanPdfStream PDF 文本流扫描（行号按页累积喂入扫描器）。
func scanPdfStream(filePath string, scanners []*patternScanner) error {
	fh, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer fh.Close()
	info, err := fh.Stat()
	if err != nil {
		return err
	}
	if info.Size() > maxScanByte {
		return fmt.Errorf("文件超过扫描上限（%dMB）", maxScanByte/(1024*1024))
	}

	reader, err := pdf.NewReader(fh, info.Size())
	if err != nil {
		return err
	}
	if reader.NumPage() > pdfMaxPages {
		// DFX-PERF-001：页数钳制
		return fmt.Errorf("PDF 页数超过 %d 页上限", pdfMaxPages)
	}
	// GetPlainText 纯文本流提取（ledongthuc/pdf 纯 Go 实现）
	plain, err := reader.GetPlainText()
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(io.LimitReader(plain, maxScanByte))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		for _, scanner := range scanners {
			scanner.feed(sc.Text(), lineNo)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// eml 扫描（AC-002：正文 + 附件递归 ≤3；标准库实现，INV-1）
// ---------------------------------------------------------------------------

// scanEmlStream eml 扫描入口。
func scanEmlStream(filePath string, scanners []*patternScanner) error {
	fh, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer fh.Close()
	msg, err := mail.ReadMessage(fh)
	if err != nil {
		return err
	}
	lineNo := 0
	return scanMimePart(msg.Header, msg.Body, msg.Header.Get("Content-Type"), scanners, &lineNo, 1)
}

// scanMimePart 递归扫描 MIME 部分（文本逐行 feed；multipart 递归；二进制兜底扫描）。
func scanMimePart(header mail.Header, body io.Reader, contentType string,
	scanners []*patternScanner, lineNo *int, depth int) error {
	if depth > emlMaxDepth {
		return nil
	}
	mediaType, params, err := mime.ParseMediaType(defaultStr(contentType, "text/plain; charset=utf-8"))
	if err != nil {
		mediaType = "text/plain"
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return nil
		}
		mr := multipart.NewReader(body, boundary)
		for {
			part, perr := mr.NextPart()
			if perr != nil {
				return nil // EOF 或该层解析失败：终止（降级原则）
			}
			if serr := scanMimePart(mail.Header(part.Header), part,
				part.Header.Get("Content-Type"), scanners, lineNo, depth+1); serr != nil {
				continue
			}
		}
	}
	if strings.HasPrefix(mediaType, "text/") {
		sc := bufio.NewScanner(io.LimitReader(body, emlMaxPartBytes))
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			*lineNo++
			for _, scanner := range scanners {
				scanner.feed(sc.Text(), *lineNo)
			}
		}
		return nil
	}
	// 二进制附件：有限字节兜底扫描
	buf := &bytes.Buffer{}
	_, _ = io.Copy(buf, io.LimitReader(body, emlMaxPartBytes))
	for _, scanner := range scanners {
		scanner.feed(readTextLoose(buf.Bytes()), *lineNo+1)
	}
	return nil
}

func defaultStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// collectScanResult 将扫描器结果汇总到 ScanResult（PDF/eml 与文本流共用出口）。
func collectScanResult(res *ScanResult, scanners []*patternScanner) {
	for _, s := range scanners {
		f := s.toFinding()
		res.Findings = append(res.Findings, f)
		res.Outcomes = append(res.Outcomes, ScanOutcome{
			PatternID: s.spec.ID,
			Hits:      s.hits,
			FirstLine: s.firstLine,
			LastLine:  s.lastLine,
			Samples:   s.samples,
			Verdict:   f.Verdict,
		})
	}
}

// ---------------------------------------------------------------------------
// 列指纹（AC-003）：blake2b-8 构建与反查命中（INV-5 脱敏）
// ---------------------------------------------------------------------------

// columnFingerprint 列指纹集（blake2b digest_size=8，与 Python
// hashlib.blake2b(digest_size=8) 字节一致）。
type columnFingerprint struct {
	column string
	hashes map[string]struct{}
}

// BuildColumnFingerprint 构建 CSV 某列的指纹集。
func BuildColumnFingerprint(csvPath, column string) (*columnFingerprint, int, error) {
	fh, err := os.Open(csvPath)
	if err != nil {
		return nil, 0, err
	}
	defer fh.Close()
	rd := csv.NewReader(fh)
	rd.FieldsPerRecord = -1
	recs, err := rd.ReadAll()
	if err != nil {
		return nil, 0, err
	}
	if len(recs) == 0 {
		return nil, 0, fmt.Errorf("CSV 为空")
	}
	idx := -1
	for i, h := range recs[0] {
		if strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")), column) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, 0, fmt.Errorf("列 %q 不存在", column)
	}
	fp := &columnFingerprint{column: column, hashes: map[string]struct{}{}}
	uniq := map[string]struct{}{}
	for _, rec := range recs[1:] {
		if idx >= len(rec) {
			continue
		}
		v := strings.TrimSpace(rec[idx])
		if v == "" {
			continue
		}
		fp.hashes[hex.EncodeToString(blake2bSum8([]byte(v)))] = struct{}{}
		uniq[v] = struct{}{}
	}
	return fp, len(uniq), nil
}

// blake2bSum8 blake2b digest_size=8（与 Python hashlib.blake2b(digest_size=8) 一致）。
func blake2bSum8(data []byte) []byte {
	sum, _ := blake2b.New(8, nil)
	sum.Write(data)
	return sum.Sum(nil)
}

// ScanWithFingerprint 指纹反查：流式扫描文本行，命中指纹记录计数+脱敏样例。
func ScanWithFingerprint(fp *columnFingerprint, filePath string, maskPrefix, maskSuffix int) (*FingerprintResult, error) {
	res := &FingerprintResult{Column: fp.column, Hits: 0, Samples: []string{}}
	fh, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	if info, serr := fh.Stat(); serr == nil && info.Size() > fingerprintMax {
		return nil, fmt.Errorf("文件超过指纹反查上限")
	}
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		for _, v := range splitFingerprintCandidates(sc.Text()) {
			sum := blake2bSum8([]byte(v))
			if _, ok := fp.hashes[hex.EncodeToString(sum)]; ok {
				res.Hits++
				if len(res.Samples) < maxSamples {
					res.Samples = append(res.Samples, maskSample(v, maskPrefix, maskSuffix))
				}
			}
		}
	}
	return res, sc.Err()
}

// FingerprintResult 指纹反查结果。
type FingerprintResult struct {
	Column  string   `json:"column"`
	Hits    int      `json:"hits"`
	Samples []string `json:"samples"`
}

// splitFingerprintCandidates 行文本候选切分（逗号/制表/管道/引号）。
func splitFingerprintCandidates(line string) []string {
	parts := strings.FieldsFunc(line, func(r rune) bool {
		return r == ',' || r == '\t' || r == '|' || r == '"' || r == ';'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// GetColumnFingerprint 候选集（导出给测试/规则层）。
func GetColumnFingerprint(csvPath, column string) (*columnFingerprint, int, error) {
	return BuildColumnFingerprint(csvPath, column)
}

