// Package layera 实现层次 A 技术核查引擎的 Go 移植（开发方案 P2）。
//
// 敏感样本扫描引擎（移植自 Python sensitive_scanner.py A5）：
//   - 流式分块扫描（1MB 分块、按行切分、尾行续传、行号连续）；
//   - 内置模式：身份证（GB 11643 校验位）、手机号、银行卡（Luhn）；
//     rules/sensitive_patterns.json 增量覆盖（同 id 覆盖 / 新增 / enable 停用）；
//   - 宽松编码读取：BOM → UTF-8 → GBK → Latin-1（对齐 Python _read_text_loose）；
//   - 自动判定仅为草稿（partial），须评估员人工复核。
//
// 正则语义说明：Python 模式使用了 (?<!\d) 后行断言，Go RE2 不支持，
// 故以"数字串起始位 + 边界断言"手写匹配器逐元素复刻语义（含贪心回退行为），
// 并以 Python 执行产生的黄金样例逐字段对等验收（sensitive_test.go）。
package layera

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"dsra-go/engines"
	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/xuri/excelize/v2"
)

const (
	chunkSize   = 1024 * 1024        // 与 Python CHUNK_SIZE 一致
	maxScanByte = 200 << 20          // 与 Python MAX_SCAN_BYTES 一致（200MB）
	maxSamples  = 3                  // 与 Python MAX_SAMPLES 一致
	nlpMaxCandidates = 12            // NLP 语义验证候选上限（每模式；INV-1 成本控制）
	encChunk    = 64 * 1024          // 文件哈希分块
)

// ---------------------------------------------------------------------------
// 校验器
// ---------------------------------------------------------------------------

var idWeights = [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
var idCheckCodes = "10X98765432"

func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }

// validateIDCard GB 11643-1999 身份证校验位验证（18 位，末位可 X）。
func validateIDCard(num string) bool {
	if len(num) != 18 {
		return false
	}
	u := strings.ToUpper(num)
	for i := 0; i < 17; i++ {
		if !isASCIIDigit(u[i]) {
			return false
		}
	}
	total := 0
	for i := 0; i < 17; i++ {
		total += int(u[i]-'0') * idWeights[i]
	}
	return idCheckCodes[total%11] == u[17]
}

// luhnValid Luhn 算法（银行卡号校验位）。
func luhnValid(num string) bool {
	total, alt := 0, false
	for i := len(num) - 1; i >= 0; i-- {
		d := int(num[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		total += d
		alt = !alt
	}
	return total%10 == 0
}

// ---------------------------------------------------------------------------
// 模式匹配（复刻 Python (?<!\d)...(?!\d) 语义）
// ---------------------------------------------------------------------------

// matchFn 在 text 中返回全部候选命中（顺序与 Python finditer 一致）。
type matchFn func(text string) []string

// scanDigitAnchored 从每个"数字串起始位"（前导字符非数字）尝试匹配。
// 这精确对应 (?<!\d) 后行断言：Python finditer 的可起始位置即数字串首
// （或前导为 X 等非数字字符处）。
func scanDigitAnchored(text string, tryAt func(text string, start int) (int, bool)) []string {
	var out []string
	for k := 0; k < len(text); {
		if isASCIIDigit(text[k]) && (k == 0 || !isASCIIDigit(text[k-1])) {
			if end, ok := tryAt(text, k); ok {
				out = append(out, text[k:end])
				k = end
				continue
			}
		}
		k++
	}
	return out
}

// matchIDCard (?<!\d)\d{17}[\dXx](?!\d)
func matchIDCard(text string) []string {
	return scanDigitAnchored(text, func(t string, k int) (int, bool) {
		if k+18 > len(t) {
			return 0, false
		}
		for i := k; i < k+17; i++ {
			if !isASCIIDigit(t[i]) {
				return 0, false
			}
		}
		c := t[k+17]
		if !isASCIIDigit(c) && c != 'X' && c != 'x' {
			return 0, false
		}
		if k+18 < len(t) && isASCIIDigit(t[k+18]) {
			return 0, false // (?!\d)
		}
		return k + 18, true
	})
}

// matchMobile (?<!\d)1[3-9]\d{9}(?!\d)
func matchMobile(text string) []string {
	return scanDigitAnchored(text, func(t string, k int) (int, bool) {
		if k+11 > len(t) {
			return 0, false
		}
		if t[k] != '1' || t[k+1] < '3' || t[k+1] > '9' {
			return 0, false
		}
		for i := k + 2; i < k+11; i++ {
			if !isASCIIDigit(t[i]) {
				return 0, false
			}
		}
		if k+11 < len(t) && isASCIIDigit(t[k+11]) {
			return 0, false // (?!\d)
		}
		return k + 11, true
	})
}

// matchBankcard (?<!\d)\d{13,19}(?!\d) —— 贪心语义：仅当数字串长度 L ∈ [13,19]
// 时命中整串；L > 19 时回退至 13 均失败（后继仍为数字），与 Python 一致。
func matchBankcard(text string) []string {
	return scanDigitAnchored(text, func(t string, k int) (int, bool) {
		l := 0
		for k+l < len(t) && isASCIIDigit(t[k+l]) {
			l++
		}
		if l < 13 || l > 19 {
			return 0, false
		}
		return k + l, true
	})
}

// ---------------------------------------------------------------------------
// 模式装载（内置 + rules/sensitive_patterns.json 增量覆盖）
// ---------------------------------------------------------------------------

type patternSpec struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	ItemCode     string   `json:"item_code"`
	Regex        string   `json:"pattern"`
	Validator    string   `json:"validator"`
	MaskedPrefix int      `json:"masked_prefix"`
	MaskedSuffix int      `json:"masked_suffix"`
	Enable       *bool    `json:"enable"` // 缺省视为 true
	match        matchFn  `json:"-"`
	regexRe      *regexp.Regexp `json:"-"` // 兜底：Go 正则可表达时使用
	compileErr   string   `json:"-"`
}

func builtinPatterns() []*patternSpec {
	on := true
	return []*patternSpec{
		{ID: "SENS-IDCARD", Name: "居民身份证号", ItemCode: "3-4-1-003",
			Regex: `(?<!\d)\d{17}[\dXx](?!\d)`, Validator: "idcard",
			MaskedPrefix: 6, MaskedSuffix: 4, Enable: &on, match: matchIDCard},
		{ID: "SENS-MOBILE", Name: "手机号码", ItemCode: "3-4-1-003",
			Regex: `(?<!\d)1[3-9]\d{9}(?!\d)`, Validator: "",
			MaskedPrefix: 3, MaskedSuffix: 4, Enable: &on, match: matchMobile},
		{ID: "SENS-BANKCARD", Name: "银行卡号（疑似）", ItemCode: "3-5-1-002",
			Regex: `(?<!\d)\d{13,19}(?!\d)`, Validator: "luhn",
			MaskedPrefix: 0, MaskedSuffix: 4, Enable: &on, match: matchBankcard},
	}
}

// loadSensitivePatterns 内置模式 + rules 文件增量（对齐 Python load_sensitive_patterns）。
func loadSensitivePatterns(rulesDir string) ([]*patternSpec, error) {
	byID := map[string]*patternSpec{}
	var order []*patternSpec
	for _, p := range builtinPatterns() {
		byID[p.ID] = p
		order = append(order, p)
	}
	if rulesDir != "" {
		data, err := os.ReadFile(filepath.Join(rulesDir, "sensitive_patterns.json"))
		if err == nil {
			var file struct {
				Patterns []struct {
					ID           string `json:"id"`
					Name         string `json:"name"`
					ItemCode     string `json:"item_code"`
					Regex        string `json:"pattern"`
					Validator    *string `json:"validator"`
					MaskedPrefix *int   `json:"masked_prefix"`
					MaskedSuffix *int   `json:"masked_suffix"`
					Enable       *bool  `json:"enable"`
				} `json:"patterns"`
			}
			if jerr := json.Unmarshal(data, &file); jerr == nil {
				for _, fp := range file.Patterns {
					// 修复 P2：enable-only 停用条目（只写 id+enable，不带 pattern）
					// 曾被整条跳过，预期关闭的内置模式继续扫描；改为有 id 即合并，
					// pattern 为空沿用原值（对齐 Python {**base, **p} merge 语义）。
					if fp.ID == "" {
						continue
					}
					base := byID[fp.ID]
					if base == nil {
						if fp.Regex == "" {
							continue // 新 id 且无 pattern：无法实例化
						}
						np := &patternSpec{ID: fp.ID, Regex: fp.Regex}
						order = append(order, np)
						base = np
						byID[fp.ID] = np
					}
					// 同 id 覆盖：JSON 有值才覆盖（merge 语义 {**base, **p}）
					if fp.Name != "" {
						base.Name = fp.Name
					}
					if fp.ItemCode != "" {
						base.ItemCode = fp.ItemCode
					}
					if fp.Regex != "" {
						base.Regex = fp.Regex
						base.match = nil // pattern 变更后内置匹配器失效，走正则兑底
					}
					if fp.Validator != nil {
						base.Validator = *fp.Validator
					}
					if fp.MaskedPrefix != nil {
						base.MaskedPrefix = *fp.MaskedPrefix
					}
					if fp.MaskedSuffix != nil {
						base.MaskedSuffix = *fp.MaskedSuffix
					}
					if fp.Enable != nil {
						base.Enable = fp.Enable
					}
					base.match = nil // 覆盖后内置匹配器失效，走正则兜底
				}
			}
			// JSON 损坏时退回内置模式（对齐 Python except: pass）
		}
	}
	var out []*patternSpec
	for _, p := range order {
		if p.Enable != nil && !*p.Enable {
			continue
		}
		if p.match == nil {
			// 兜底：Go 正则可编译则使用；RE2 不支持的后行断言等降级为编译错误
			re, cerr := regexp.Compile(p.Regex)
			if cerr != nil {
				p.compileErr = cerr.Error()
			} else {
				p.regexRe = re
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// 扫描器状态（对齐 Python _PatternScanner）
// ---------------------------------------------------------------------------

type patternScanner struct {
	spec      *patternSpec
	hits      int
	samples   []string
	raws      []string // 原始候选（内存用，供 NLP 语义验证；不序列化）
	firstLine int
	lastLine  int
	errors    int
	allow     *AllowList // 敏感扫描例外清单（AC 降噪：命中例外不计数）
}

// AllowList 例外清单（对齐 Macie allow list：文本精确 + regex 模式两类）。
type AllowList struct {
	Texts   []*regexp.Regexp `json:"-"` // allow_text 编译为 ^...$ 精确匹配
	Regexes []*regexp.Regexp `json:"-"` // allow_regex 子串匹配
	Count   int              `json:"count"` // 登记条数
}

// LoadAllowList 加载 rules/allow_list.json（缺失/非法回退空清单）。
func LoadAllowList(rulesDir string) *AllowList {
	al := &AllowList{}
	if rulesDir == "" {
		return al
	}
	raw, err := os.ReadFile(filepath.Join(rulesDir, "allow_list.json"))
	if err != nil {
		return al
	}
	var box struct {
		AllowText  []string `json:"allow_text"`
		AllowRegex []string `json:"allow_regex"`
	}
	if json.Unmarshal(raw, &box) != nil {
		return al
	}
	for _, t := range box.AllowText {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if rx, err := regexp.Compile("(?i)^" + regexp.QuoteMeta(t) + "$"); err == nil {
			al.Texts = append(al.Texts, rx)
			al.Count++
		}
	}
	for _, r := range box.AllowRegex {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if rx, err := regexp.Compile("(?i)" + r); err == nil {
			al.Regexes = append(al.Regexes, rx)
			al.Count++
		}
	}
	return al
}

// Allowed 候选值是否命中例外清单。
func (a *AllowList) Allowed(v string) bool {
	if a == nil {
		return false
	}
	for _, rx := range a.Texts {
		if rx.MatchString(v) {
			return true
		}
	}
	for _, rx := range a.Regexes {
		if rx.MatchString(v) {
			return true
		}
	}
	return false
}

func maskSample(sample string, prefix, suffix int) string {
	r := []rune(sample)
	if len(r) <= prefix+suffix {
		return strings.Repeat("*", len(r))
	}
	return string(r[:prefix]) + strings.Repeat("*", len(r)-prefix-suffix) + string(r[len(r)-suffix:])
}

func (s *patternScanner) feed(text string, lineNo int) {
	var candidates []string
	if s.spec.match != nil {
		candidates = s.spec.match(text)
	} else if s.spec.regexRe != nil {
		for _, m := range s.spec.regexRe.FindAllString(text, -1) {
			candidates = append(candidates, m)
		}
	} else {
		return // 编译降级：该模式本轮不可用
	}
	for _, raw := range candidates {
		if s.allow.Allowed(raw) {
			continue // 例外清单命中：不计数（对齐 Macie allow list 降噪）
		}
		switch s.spec.Validator {
		case "idcard":
			if !validateIDCard(raw) {
				continue
			}
		case "luhn":
			if !luhnValid(raw) {
				continue
			}
		case "uscc":
			if !ValidateUSCC(raw) {
				continue
			}
		case "high_entropy":
			if !validateHighEntropy(raw) {
				continue
			}
		}
		s.hits++
		if len(s.raws) < nlpMaxCandidates {
			s.raws = append(s.raws, raw) // 原始值（NLP 语义验证输入；内存用）
		}
		if s.firstLine == 0 {
			s.firstLine = lineNo
		}
		s.lastLine = lineNo
		if len(s.samples) < maxSamples {
			s.samples = append(s.samples, maskSample(raw, s.spec.MaskedPrefix, s.spec.MaskedSuffix))
		}
	}
}

func (s *patternScanner) toFinding() engines.Finding {
	if s.spec.compileErr != "" {
		return engines.Finding{
			RuleID: s.spec.ID, ItemCode: s.spec.ItemCode, Verdict: engines.VerdictError,
			Summary: "模式编译降级（Go 正则不支持该语法）",
			Detail:  s.spec.compileErr,
		}
	}
	if s.hits == 0 {
		return engines.Finding{
			RuleID: s.spec.ID, ItemCode: s.spec.ItemCode, Verdict: engines.VerdictNotFound,
			Summary: "未发现该类敏感数据",
		}
	}
	loc := fmt.Sprintf("首处行号 %d", s.firstLine)
	if s.lastLine != s.firstLine {
		loc = fmt.Sprintf("首处行号 %d，末处行号 %d", s.firstLine, s.lastLine)
	}
	return engines.Finding{
		RuleID: s.spec.ID, ItemCode: s.spec.ItemCode, Verdict: engines.VerdictPartial,
		Summary: fmt.Sprintf("发现 %d 处明文%s", s.hits, s.spec.Name),
		Detail: fmt.Sprintf("发现 %d 处明文%s（%s）；脱敏样例：%s",
			s.hits, s.spec.Name, loc, strings.Join(s.samples, "、")),
	}
}

// ---------------------------------------------------------------------------
// 宽松编码读取（对齐 Python _read_text_loose）
// ---------------------------------------------------------------------------

var bomUTF8 = []byte{0xef, 0xbb, 0xbf}

func replaceInvalidUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			sb.WriteRune('\uFFFD')
			i++
			continue
		}
		sb.WriteRune(r)
		i += size
	}
	return sb.String()
}

func decodeUTF16(raw []byte, little bool) string {
	u := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		if little {
			u = append(u, uint16(raw[i])|uint16(raw[i+1])<<8)
		} else {
			u = append(u, uint16(raw[i])<<8|uint16(raw[i+1]))
		}
	}
	runes := utf16.Decode(u)
	var sb strings.Builder
	for _, r := range runes {
		sb.WriteRune(r)
	}
	return sb.String()
}

func latin1(raw []byte) string {
	var sb strings.Builder
	for _, b := range raw {
		sb.WriteRune(rune(b))
	}
	return sb.String()
}

// readTextLoose BOM → UTF-8 → GBK → Latin-1（宽松编码，兼容现场导出文件）。
func readTextLoose(raw []byte) string {
	if bytesHasPrefix(raw, bomUTF8) {
		return replaceInvalidUTF8(raw[3:])
	}
	if bytesHasPrefix(raw, []byte{0xff, 0xfe}) {
		return decodeUTF16(raw[2:], true)
	}
	if bytesHasPrefix(raw, []byte{0xfe, 0xff}) {
		return decodeUTF16(raw[2:], false)
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	if dec, err := gbkDecodeStrict(raw); err == nil {
		return dec
	}
	return latin1(raw)
}

func bytesHasPrefix(b, prefix []byte) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i := range prefix {
		if b[i] != prefix[i] {
			return false
		}
	}
	return true
}

// gbkDecodeStrict GBK 解码（strict 语义模拟）：x/text 驱动将无效字节替换为 U+FFFD，
// 若结果含 U+FFFD 即视为解码失败（Python strict 语义下将回退 Latin-1）。
// 说明：GBK 编码映射中不存在 U+FFFD 字符，故 FFFD 出现必由无效输入导致。
func gbkDecodeStrict(raw []byte) (string, error) {
	out, err := simplifiedchinese.GBK.NewDecoder().Bytes(raw)
	if err != nil {
		return "", err
	}
	if strings.ContainsRune(string(out), '\uFFFD') {
		return "", errors.New("invalid gbk")
	}
	return string(out), nil
}

// SensitiveHit 敏感命中摘要（供层次 B banner 扫描复用，规则单源）。
type SensitiveHit struct {
	PatternID string   `json:"pattern_id"`
	Count     int      `json:"count"`
	Samples   []string `json:"samples,omitempty"`
}

// ScanSensitiveText 对任意文本执行敏感模式扫描（与 A5 同一规则单源与校验器）。
// 供层次 B banner 内容检测复用；仅返回有命中的模式。
func ScanSensitiveText(text, rulesDir string) []SensitiveHit {
	patterns, err := loadSensitivePatterns(rulesDir)
	if err != nil {
		return nil
	}
	var out []SensitiveHit
	for _, p := range patterns {
		s := &patternScanner{spec: p}
		s.feed(text+"\n", 1)
		if s.hits > 0 {
			out = append(out, SensitiveHit{PatternID: p.ID, Count: s.hits, Samples: s.samples})
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// 引擎契约实现
// ---------------------------------------------------------------------------

// ScanOutcome 结构化扫描输出（测试对等断言用）。
type ScanOutcome struct {
	PatternID string   `json:"pattern_id"`
	Hits      int      `json:"hits"`
	FirstLine int      `json:"first_line"`
	LastLine  int      `json:"last_line"`
	Samples   []string `json:"samples"`
	Verdict   string   `json:"verdict"`
	// ML/NER 语义检测（INV-1 可降级：sidecar 不可用时空）
	MLStatus     string             `json:"ml_status,omitempty"`     // verified | degraded
	MLSuspect    int                `json:"ml_suspect,omitempty"`    // 语义判定为测试数据/无关文本的候选数
	MLVerdicts   []SemanticVerdict  `json:"ml_verdicts,omitempty"`
}

// ScanFile 对数据样本执行敏感数据流式扫描（对齐 Python scan_file）。
func ScanFile(filePath, rulesDir string) (*ScanResult, error) {
	return scanFileInternal(filePath, rulesDir, nil)
}

// ScanFileWithNLP 敏感扫描 + ML/NER 语义验证（INV-1 可降级：nlp 为 nil 或
// 不可用时行为与 ScanFile 完全一致）。
func ScanFileWithNLP(filePath, rulesDir string, nlp *NLPClient) (*ScanResult, error) {
	return scanFileInternal(filePath, rulesDir, nlp)
}

// applyNLP 规则命中候选的语义验证（AC：降噪 + 语义归类）：
// testdata/irrelevant 锚点高分 → ml_suspect 标记（疑似测试数据，降噪）；
// 其余敏感锚点高分 → ml_label 语义归类确认。
func applyNLP(res *ScanResult, scanners []*patternScanner, nlp *NLPClient) {
	if nlp == nil || nlp.Disabled.Load() {
		return
	}
	for i, sc := range scanners {
		if sc.hits == 0 || len(sc.raws) == 0 {
			continue
		}
		results, err := nlp.SemanticScore(sc.raws)
		if err != nil {
			res.MLStatus = "degraded"
			res.Findings = append(res.Findings, engines.Finding{
				RuleID: sc.spec.ID, ItemCode: sc.spec.ItemCode, Verdict: engines.VerdictError,
				Summary: "NLP 语义验证降级", Detail: err.Error(),
			})
			continue
		}
		res.MLStatus = "verified"
		suspect := 0
		var verdicts []SemanticVerdict
		for _, r := range results {
			v := SemanticVerdict{Label: r.Best, Confidence: r.Score}
			// 降噪语义：testdata/irrelevant 高分（≥0.6）→ 疑似测试数据
			if (r.Best == "testdata" || r.Best == "irrelevant") && r.Score >= 0.6 {
				v.Suspect = true
				suspect++
			}
			verdicts = append(verdicts, v)
		}
		if i < len(res.Outcomes) {
			res.Outcomes[i].MLStatus = "verified"
			res.Outcomes[i].MLSuspect = suspect
			res.Outcomes[i].MLVerdicts = verdicts
		}
		if suspect > 0 {
			res.Findings = append(res.Findings, engines.Finding{
				RuleID: sc.spec.ID, ItemCode: sc.spec.ItemCode, Verdict: engines.VerdictError,
				Summary: fmt.Sprintf("NLP 语义降噪：%d/%d 命中疑似测试数据（roberta-wwm 语义判定）",
					suspect, len(results)),
				Detail: "语义锚点 testdata/irrelevant 高分；建议转人工确认或登记例外清单",
			})
		}
	}
}

// scanFileInternal 统一扫描入口（nlp 可选）。
func scanFileInternal(filePath, rulesDir string, nlp *NLPClient) (*ScanResult, error) {
	res := &ScanResult{
		CheckType: "sensitive_data",
		FileName:  filepath.Base(filePath),
	}
	hash, err := sha256File(filePath)
	if err != nil {
		res.FileError = fmt.Sprintf("文件读取失败：%v", err)
		res.Findings = append(res.Findings, engines.Finding{
			RuleID: "FILE-ERR", Verdict: engines.VerdictError,
			Summary: "文件读取", Detail: res.FileError,
		})
		return res, nil // 降级不抛出（对齐 Python）
	}
	res.FileHash = hash

	st, err := os.Stat(filePath)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxScanByte {
		res.FileError = fmt.Sprintf("文件超过扫描上限（%dMB）", maxScanByte/(1024*1024))
		res.Findings = append(res.Findings, engines.Finding{
			RuleID: "FILE-BIG", Verdict: engines.VerdictError,
			Summary: "文件超限", Detail: res.FileError,
		})
		return res, nil
	}

	patterns, err := loadSensitivePatterns(rulesDir)
	if err != nil {
		return nil, err
	}
	allow := LoadAllowList(rulesDir)
	scanners := make([]*patternScanner, 0, len(patterns))
	for _, p := range patterns {
		scanners = append(scanners, &patternScanner{spec: p, allow: allow})
	}
	if len(scanners) == 0 {
		res.Findings = append(res.Findings, engines.Finding{
			RuleID: "PATTERNS-MISSING", Verdict: engines.VerdictError,
			Summary: "识别模式", Detail: "无可用识别模式",
		})
		return res, nil
	}

	ext := strings.ToLower(filepath.Ext(res.FileName))
	if ext == ".pdf" {
		if serr := scanPdfStream(filePath, scanners); serr != nil {
			res.FileError = fmt.Sprintf("PDF 解析失败：%v", serr)
			res.Findings = append(res.Findings, engines.Finding{
				RuleID: "SCAN-ERR", Verdict: engines.VerdictError,
				Summary: "扫描降级", Detail: res.FileError,
			})
		}
		// PDF 结果收集与文本流一致
		collectScanResult(res, scanners)
		applyNLP(res, scanners, nlp)
		return res, nil
	}
	if ext == ".eml" {
		if serr := scanEmlStream(filePath, scanners); serr != nil {
			res.FileError = fmt.Sprintf("eml 解析失败：%v", serr)
			res.Findings = append(res.Findings, engines.Finding{
				RuleID: "SCAN-ERR", Verdict: engines.VerdictError,
				Summary: "扫描降级", Detail: res.FileError,
			})
		}
		collectScanResult(res, scanners)
		applyNLP(res, scanners, nlp)
		return res, nil
	}
	if ext == ".xlsx" || ext == ".xlsm" {
		// Excel 扫描（P2 补齐）：excelize 流式行迭代，单元格文本逐行喂入规则扫描器（规则单源）
		if serr := scanXlsxStream(filePath, scanners); serr != nil {
			res.FileError = fmt.Sprintf("Excel 解析失败：%v", serr)
			res.Findings = append(res.Findings, engines.Finding{
				RuleID: "SCAN-ERR", Verdict: engines.VerdictError,
				Summary: "扫描降级", Detail: res.FileError,
			})
		}
	} else {
		if serr := scanTextStream(filePath, scanners); serr != nil {
			res.FileError = fmt.Sprintf("扫描异常：%v", serr)
			res.Findings = append(res.Findings, engines.Finding{
				RuleID: "SCAN-ERR", Verdict: engines.VerdictError,
				Summary: "扫描降级", Detail: res.FileError,
			})
		}
	}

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
	applyNLP(res, scanners, nlp)
	return res, nil
}

func scanTextStream(filePath string, scanners []*patternScanner) error {
	fh, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer func() { _ = fh.Close() }()

	lineNo := 0
	tail := []byte{}
	buf := make([]byte, chunkSize)
	for {
		n, rerr := io.ReadFull(fh, buf)
		if n > 0 {
			chunk := append(tail, buf[:n]...)
			parts := splitLines(chunk)
			tail = parts[len(parts)-1]
			for _, raw := range parts[:len(parts)-1] {
				lineNo++
				text := readTextLoose(append(raw, '\n'))
				for _, s := range scanners {
					s.feed(text, lineNo)
				}
			}
		}
		if rerr != nil {
			if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
				break
			}
			return rerr
		}
	}
	if len(tail) > 0 {
		lineNo++
		text := readTextLoose(tail)
		for _, s := range scanners {
			s.feed(text, lineNo)
		}
	}
	return nil
}

// maxXlsxUncompressed XLSX 解压后总量上限（AUD-P2-03：防 zip 炸弹——压缩体积
// 上限无法约束膨胀比，5MB 压缩包可膨胀数十 GB）。
const maxXlsxUncompressed = 2 << 30 // 2GB

// precheckXlsx 预检 zip 条目解压尺寸总和（超过上限拒绝解析）。
func precheckXlsx(path string) error {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	total := int64(0)
	for _, f := range zr.File {
		total += int64(f.UncompressedSize64)
		if total > maxXlsxUncompressed {
			return fmt.Errorf("xlsx 解压后体积超限（≥%d MB），疑似 zip 炸弹，拒绝解析", total>>20)
		}
	}
	return nil
}

// scanXlsxStream Excel 样本流式扫描（excelize StreamReader 对齐 Python openpyxl
// read_only 语义：逐 sheet 逐行取单元格文本，行号按工作表内行计数喂入扫描器；
// 解析失败向上返回，由调用方统一降级为 error finding）。
func scanXlsxStream(filePath string, scanners []*patternScanner) error {
	// AUD-P2-03：解析前预检解压尺寸。
	if err := precheckXlsx(filePath); err != nil {
		return err
	}
	f, err := excelize.OpenFile(filePath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	for _, sheet := range f.GetSheetList() {
		rows, err := f.Rows(sheet)
		if err != nil {
			continue // 单表损坏不阻塞其余工作表
		}
		lineNo := 0
		for rows.Next() {
			lineNo++
			cols, err := rows.Columns()
			if err != nil {
				continue
			}
			text := strings.Join(cols, ",")
			if strings.TrimSpace(text) == "" {
				continue
			}
			for _, sc := range scanners {
				sc.feed(text, lineNo)
			}
		}
		_ = rows.Close()
	}
	return nil
}

func splitLines(chunk []byte) [][]byte {
	var parts [][]byte
	start := 0
	for i := 0; i < len(chunk); i++ {
		if chunk[i] == '\n' {
			parts = append(parts, chunk[start:i])
			start = i + 1
		}
	}
	parts = append(parts, chunk[start:])
	return parts
}

// ScanResult 结构化结果（对齐 TechCheckResult 三层结构）。
type ScanResult struct {
	CheckType string           `json:"check_type"`
	FileName  string           `json:"file_name"`
	FileHash  string           `json:"file_hash"`
	Findings  []engines.Finding `json:"findings"`
	FileError string           `json:"file_error,omitempty"`
	Outcomes  []ScanOutcome    `json:"outcomes"`
	MLStatus  string           `json:"ml_status,omitempty"` // verified | degraded | （空=未启用）
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.CopyBuffer(h, f, make([]byte, encChunk)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ---------------------------------------------------------------------------
// engines.Engine 契约
// ---------------------------------------------------------------------------

// SensitiveSampleEngine 层次 A 敏感样本扫描引擎。
type SensitiveSampleEngine struct {
	RulesDir string
}

// Spec 引擎描述。
func (e *SensitiveSampleEngine) Spec() engines.EngineSpec {
	return engines.EngineSpec{
		ID:           "sensitive_sample_scan",
		Layer:        engines.LayerA,
		Version:      "1.0.0",
		Capabilities: []string{"file_scan", "sensitive_data"},
		RulesDep:     []string{"sensitive_patterns"},
		RequiresAuth: false,
	}
}

// Run 执行扫描（Target 为样本文件路径；规则目录取 e.RulesDir，空则用 "rules"）。
func (e *SensitiveSampleEngine) Run(ctx engines.RunContext) (*engines.EngineResult, error) {
	rulesDir := e.RulesDir
	if rulesDir == "" {
		rulesDir = "rules"
	}
	res, err := ScanFile(ctx.Target, rulesDir)
	if err != nil {
		return nil, err
	}
	if ctx.Progress != nil {
		ctx.Progress(100, "scan complete")
	}
	return &engines.EngineResult{
		EngineID: e.Spec().ID,
		Version:  e.Spec().Version,
		Findings: res.Findings,
	}, nil
}


