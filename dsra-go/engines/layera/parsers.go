package layera

import (
	"encoding/csv"
	"errors"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// 取证文件事实抽取（对齐 Python _parse_*_facts：解析与规则评估分离）
// ---------------------------------------------------------------------------

// facts 汇总单文件事实。pairs 保留插入序（Python dict 语义）；
// ini 解析器键为 (section,key)，kv_text 解析器键为纯 key。
type facts struct {
	pairs []kvPair
	// ini/其它共用的原文
	raw string
	// csv_table
	columns []string
	rows    []map[string]string
	// sql_text
	createUsers []sqlUser
	grants      []sqlGrant
	// log_text
	dates         []string // yyyy-mm-dd（去重排序）
	rowsCount     int
	failureEvents int
}

type kvPair struct {
	section string // ini 用；kv_text 为空
	key     string
	value   string
	tuple   bool // true=ini (section,key)
}

type sqlUser struct {
	User     string
	Host     string
	Password string
}

type sqlGrant struct {
	Privileges string
	Object     string
	User       string
	Host       string
}

// normValue 配置值归一化：去引号/空白/注释、统一小写（对齐 _norm_value）。
func normValue(value string) string {
	v := strings.TrimSpace(value)
	v = strings.Trim(v, `'"`)
	v = strings.TrimSpace(v)
	for _, marker := range []string{"#", ";"} {
		if idx := strings.Index(v, marker); idx > -1 {
			v = v[:idx]
		}
	}
	v = strings.TrimSpace(v)
	return strings.ToLower(v)
}

func toNumber(value string) (float64, bool) {
	v := normValue(value)
	if v == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, false
	}
	return f, true
}

func truthy(value string) bool {
	switch normValue(value) {
	case "1", "on", "yes", "true", "enabled", "启用", "已启用", "是":
		return true
	}
	return false
}

var (
	iniSectionRe = regexp.MustCompile(`^\[([^\]]+)\]`)
	spaceKeyRe   = regexp.MustCompile(`^[A-Za-z_][\w.\-]*$`)
	kvLineRe     = regexp.MustCompile(`^([^=:]{1,80}?)[=:]\s*(.+)$`)
)

// parseIniFacts 解析 [section] 配置（key=value 与空格指令式）。
func parseIniFacts(text string) *facts {
	f := &facts{raw: text}
	section := ""
	for _, line := range pythonSplitLines(text) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if m := iniSectionRe.FindStringSubmatch(line); m != nil {
			section = strings.ToLower(strings.TrimSpace(m[1]))
			continue
		}
		if idx := strings.Index(line, "="); idx > -1 {
			key := strings.ToLower(strings.TrimSpace(line[:idx]))
			val := strings.TrimSpace(line[idx+1:])
			if key != "" {
				f.pairs = append(f.pairs, kvPair{section: section, key: key, value: val, tuple: true})
			}
			continue
		}
		// 空格分隔指令式（nginx/apache：ssl_protocols TLSv1.2 TLSv1.3;）
		parts := splitNone1(line)
		if len(parts) == 2 && spaceKeyRe.MatchString(parts[0]) {
			key := strings.ToLower(parts[0])
			val := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(parts[1]), ";"))
			f.pairs = append(f.pairs, kvPair{section: section, key: key, value: val, tuple: true})
		}
	}
	return f
}

// splitNone1 模拟 Python line.split(None, 1)：任意空白分割一次，去除首部空白。
func splitNone1(s string) []string {
	s = strings.TrimLeft(s, " \t\v\f\r")
	i := strings.IndexAny(s, " \t\v\f\r")
	if i < 0 {
		return []string{s}
	}
	rest := strings.TrimLeft(s[i:], " \t\v\f\r")
	if rest == "" {
		return []string{s}
	}
	return []string{s[:i], rest}
}

// pythonSplitLines 模拟 str.splitlines()（覆盖 \r\n / \n / \r）。
func pythonSplitLines(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	start := 0
	i := 0
	for i < len(s) {
		c := s[i]
		if c == '\n' {
			out = append(out, s[start:i])
			i++
			start = i
		} else if c == '\r' {
			out = append(out, s[start:i])
			i++
			if i < len(s) && s[i] == '\n' {
				i++
			}
			start = i
		} else {
			i++
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// winPolicyAlias Windows 密码策略键归一化（secedit 英文键 / net accounts 中英文键）。
var winPolicyAlias = map[string]string{
	"minimumpasswordlength": "min_pwd_len",
	"密码长度最小值":             "min_pwd_len",
	"passwordcomplexity":    "pwd_complexity",
	"密码复杂性要求":               "pwd_complexity",
	"maximumpasswordage":    "max_pwd_age",
	"密码最长使用期限(天)":           "max_pwd_age",
	"maximum password age (days)": "max_pwd_age",
	"minimumpasswordage":          "min_pwd_age",
	"密码最短使用期限(天)":                 "min_pwd_age",
	"minimum password age (days)": "min_pwd_age",
	"lockoutbadcount":             "lockout_threshold",
	"锁定阈值":                        "lockout_threshold",
	"帐户锁定阈值":                      "lockout_threshold",
	"账户锁定阈值":                      "lockout_threshold",
	"lockout threshold":           "lockout_threshold",
}

// parseKVTextFacts 松散 key=value / key: value 行（secedit、net accounts 输出）。
func parseKVTextFacts(text string) *facts {
	f := &facts{raw: text}
	for _, line := range pythonSplitLines(text) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := kvLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		rawKey := strings.TrimSpace(m[1])
		rawKey = strings.NewReplacer("（", "(", "）", ")", "：", ":").Replace(rawKey)
		val := strings.TrimSpace(m[2])
		keyL := strings.ToLower(rawKey)
		normKey := winPolicyAlias[keyL]
		if normKey == "" {
			normKey = winPolicyAlias[rawKey]
		}
		if normKey != "" {
			f.pairs = append(f.pairs, kvPair{key: normKey, value: val})
		}
	}
	return f
}

// sniffDelimiter CSV 分隔符判定（简化启发式：候选 , ; \t 中取计数最高者；
// Python csv.Sniffer 的列一致性判定对现场规整导出结果一致）。
func sniffDelimiter(sample string) rune {
	comma := strings.Count(sample, ",")
	semi := strings.Count(sample, ";")
	tab := strings.Count(sample, "\t")
	if semi > comma && semi >= tab && semi > 0 {
		return ';'
	}
	if tab > comma && tab > 0 {
		return '\t'
	}
	return ','
}

func parseCSVRows(text string, delim rune) [][]string {
	r := csv.NewReader(strings.NewReader(text))
	r.Comma = delim
	r.FieldsPerRecord = -1 // 各行列数可变（Python csv.reader 行为）
	var rows [][]string
	for {
		cells, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			// Python csv.reader 容错较弱；Go 对异常行跳过并继续（降级不抛出）
			continue
		}
		rows = append(rows, cells)
	}
	return rows
}

// parseCSVTableFacts 带表头 CSV/TSV 表（账号清单导出）。
func parseCSVTableFacts(text string) *facts {
	f := &facts{raw: text}
	sample := text
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	delim := sniffDelimiter(sample)

	rows := parseCSVRows(text, delim)
	var columns []string
	for i, cells := range rows {
		trimmed := make([]string, len(cells))
		any := false
		for j, c := range cells {
			trimmed[j] = strings.TrimSpace(c)
			if trimmed[j] != "" {
				any = true
			}
		}
		if !any {
			continue
		}
		if i == 0 {
			columns = make([]string, len(trimmed))
			for j, c := range trimmed {
				columns[j] = strings.ToLower(c)
			}
			continue
		}
		row := map[string]string{}
		if len(columns) > 0 {
			n := len(columns)
			if len(trimmed) < n {
				n = len(trimmed)
			}
			for j := 0; j < n; j++ {
				row[columns[j]] = trimmed[j]
			}
		} else {
			for j, c := range trimmed {
				row[strconv.Itoa(j)] = c
			}
		}
		f.rows = append(f.rows, row)
	}
	f.columns = columns
	return f
}

var (
	logFailRe   = regexp.MustCompile(`(?i)登录失败|密码错误|鉴权失败|认证失败|failed\s+(?:password|login)|authentication\s+fail|invalid\s+password|login\s+incorrect`)
	logDateRe   = regexp.MustCompile(`(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?:[ T]\d{1,2}:\d{2}(?::\d{2})?)?`)
	logColAlias = map[string]map[string]bool{
		"time": {"time": true, "timestamp": true, "datetime": true, "date": true,
			"操作时间": true, "时间": true, "登录时间": true, "eventtime": true},
		"user": {"user": true, "username": true, "account": true, "login": true,
			"user_name": true, "账号": true, "用户": true, "操作账号": true, "操作人": true, "用户名": true},
		"ip": {"ip": true, "src_ip": true, "source_ip": true, "client_ip": true, "host": true,
			"ip地址": true, "客户端ip": true, "源地址": true, "源ip": true},
		"operation": {"action": true, "operation": true, "event": true, "operation_type": true,
			"操作": true, "事件": true, "行为": true, "操作类型": true, "处理方式": true},
	}
)

// parseLogFacts 审计日志样本：时间戳、CSV 列、行统计、登录失败事件。
func parseLogFacts(text string) *facts {
	f := &facts{raw: text}
	f.failureEvents = len(logFailRe.FindAllString(text, -1))

	// 时间戳抽取：Python 使用 (?<!\d) 后行断言，Go 以"前一字符非数字"过滤等价实现
	dateSet := map[string]bool{}
	for _, loc := range logDateRe.FindAllStringSubmatchIndex(text, -1) {
		if loc[0] > 0 && isASCIIDigit(text[loc[0]-1]) {
			continue // (?<!\d)
		}
		y, _ := strconv.Atoi(text[loc[2]:loc[3]])
		mo, _ := strconv.Atoi(text[loc[4]:loc[5]])
		d, _ := strconv.Atoi(text[loc[6]:loc[7]])
		if !validCivilDate(y, mo, d) {
			continue // Python datetime 构造 ValueError → 跳过
		}
		dateSet[fmtDateKey(y, mo, d)] = true
	}
	f.dates = make([]string, 0, len(dateSet))
	for k := range dateSet {
		f.dates = append(f.dates, k)
	}
	sort.Strings(f.dates)

	// CSV 表格日志识别（首行分隔列数 >=1）
	lines := pythonSplitLines(text)
	head := ""
	if len(lines) > 0 {
		head = strings.TrimSuffix(lines[0], "\r")
	}
	sep := rune(',')
	if strings.Count(head, "\t") > strings.Count(head, ",") {
		sep = '\t'
	}
	if strings.Count(head, string(sep)) >= 1 {
		rows := parseCSVRows(text, sep)
		if len(rows) >= 2 {
			for _, c := range rows[0] {
				c = strings.ToLower(strings.TrimSpace(c))
				if c != "" {
					f.columns = append(f.columns, c)
				}
			}
			for _, r := range rows[1:] {
				any := false
				for _, c := range r {
					if strings.TrimSpace(c) != "" {
						any = true
						break
					}
				}
				if any {
					f.rowsCount++
				}
			}
		}
	}
	return f
}

func validCivilDate(y, m, d int) bool {
	if m < 1 || m > 12 || d < 1 {
		return false
	}
	days := []int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if m == 2 && (y%4 == 0 && (y%100 != 0 || y%400 == 0)) {
		days[1] = 29
	}
	return d <= days[m-1]
}

func fmtDateKey(y, m, d int) string {
	s := strconv.Itoa(y) + "-"
	if m < 10 {
		s += "0"
	}
	s += strconv.Itoa(m) + "-"
	if d < 10 {
		s += "0"
	}
	s += strconv.Itoa(d)
	return s
}

var (
	// 修复 P3：MySQL 8 默认语法 `IDENTIFIED WITH caching_sha2_password AS '$A$005$…'`
	// 原正则仅识别 IDENTIFIED BY，WITH/AS 形式的认证串不捕获 → 被判空口令误报。
	// 扩展为 BY/AS 双形式（WITH <插件名> 可选），AS 后哈希串非空即不判空口令。
	sqlCreateRe = regexp.MustCompile(`(?is)CREATE\s+USER\s+(?:IF\s+NOT\s+EXISTS\s+)?` + "`?" + `([^'` + "`" + `\s]+)` + "`?" + `@` + "`?" + `([^'` + "`" + `\s]+)` + "`?" +
		`(?:\s+IDENTIFIED\s+(?:WITH\s+` + "`?" + `[\w$]+` + "`?" + `\s+)?(?:BY|AS)\s+(?:PASSWORD\s+)?'([^']*)')?`)
	sqlGrantRe  = regexp.MustCompile(`(?is)GRANT\s+(.+?)\s+ON\s+(.+?)\s+TO\s+` + "`?" + `([^'` + "`" + `\s;]+)` + "`?" + `@` + "`?" + `([^'` + "`" + `\s;]+)` + "`?")
)

// parseSQLFacts SQL 导出中的账号语句（CREATE USER / GRANT）。
func parseSQLFacts(text string) *facts {
	f := &facts{raw: text}
	for _, m := range sqlCreateRe.FindAllStringSubmatch(text, -1) {
		u := sqlUser{User: m[1], Host: strings.Trim(m[2], "`'\"")}
		if len(m) > 3 {
			u.Password = m[3]
		}
		f.createUsers = append(f.createUsers, u)
	}
	for _, m := range sqlGrantRe.FindAllStringSubmatch(text, -1) {
		g := sqlGrant{Privileges: m[1], Object: m[2], User: m[3],
			Host: strings.Trim(m[4], "`'\"")}
		f.grants = append(f.grants, g)
	}
	return f
}

// regexpCompileCI 大小写不敏感编译（对齐 re.search(p, text, re.IGNORECASE)）。
func regexpCompileCI(p string) (*regexp.Regexp, error) {
	return regexp.Compile("(?i)" + p)
}

// parserFor 解析器类型分派（对齐 _PARSERS）。
func parserFor(parserType string) (func(string) *facts, error) {
	switch parserType {
	case "ini":
		return parseIniFacts, nil
	case "kv_text":
		return parseKVTextFacts, nil
	case "csv_table":
		return parseCSVTableFacts, nil
	case "sql_text":
		return parseSQLFacts, nil
	case "log_text":
		return parseLogFacts, nil
	}
	return nil, errors.New("unknown parser")
}
