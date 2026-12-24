package layera

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"dsra-go/engines"
)

// ---------------------------------------------------------------------------
// 规则评估（对齐 Python _eval_*_rule 五类评估器）
// ---------------------------------------------------------------------------

// ruleMap 规则字段访问助手（规则 JSON 直接作为数据复用）。
func rstr(rule map[string]any, key string) string {
	if v, ok := rule[key]; ok {
		if s, ok2 := v.(string); ok2 {
			return s
		}
	}
	return ""
}

func rStrList(rule map[string]any, key string) []string {
	var out []string
	if v, ok := rule[key].([]any); ok {
		for _, item := range v {
			if s, ok2 := item.(string); ok2 {
				out = append(out, s)
			}
		}
	}
	return out
}

func rFloatDefault(rule map[string]any, key string, def float64) float64 {
	if v, ok := rule[key].(float64); ok {
		return v
	}
	return def
}

func rBool(rule map[string]any, key string) bool {
	v, ok := rule[key].(bool)
	return ok && v
}

// formatDetail 复刻 Python str.format 的 {key}/{value} 占位符。
func formatDetail(tpl, key, value string) string {
	out := strings.ReplaceAll(tpl, "{key}", key)
	return strings.ReplaceAll(out, "{value}", value)
}

func defaultKvDetail() string { return "配置项 {key} 当前值：{value}" }

// kvLookup 键查找（对齐 Python 双解析器键语义：ini 元组 / kv_text 字符串）。
func kvLookup(f *facts, key, section string) (string, bool) {
	if section == "" {
		for _, p := range f.pairs {
			if p.key == key {
				return p.value, true
			}
		}
		return "", false
	}
	for _, p := range f.pairs {
		if p.tuple && p.section == section && p.key == key {
			return p.value, true
		}
		if !p.tuple && p.key == key {
			return p.value, true
		}
	}
	return "", false
}

func evalKvRule(rule map[string]any, f *facts) CheckFinding {
	key := strings.ToLower(rstr(rule, "key"))
	section := strings.ToLower(rstr(rule, "section"))

	rawValue, found := kvLookup(f, key, section)
	missingAs := rstr(rule, "missing_as")
	if missingAs == "" {
		missingAs = engines.VerdictNotFound
	}
	if !found {
		return CheckFinding{
			RuleID: rstr(rule, "id"), RuleName: rstr(rule, "name"), ItemCode: rstr(rule, "item_code"),
			Verdict: missingAs, VerdictLabel: VerdictLabel(missingAs),
			Detail: fmt.Sprintf("配置项 %s 未在文件中发现", rstr(rule, "key")),
			Advice: rstr(rule, "advice"),
		}
	}

	op := rstr(rule, "op")
	if op == "" {
		op = "in_values"
	}
	verdict := engines.VerdictNotFound
	switch op {
	case "in_values":
		values := lowerAll(rStrList(rule, "values"))
		alt := lowerAll(rStrList(rule, "partial_values"))
		nv := normValue(rawValue)
		if truthy(rawValue) && anyIn(values, "on", "1", "yes", "true") {
			verdict = engines.VerdictPass
		} else if anyIn(values, nv) {
			verdict = engines.VerdictPass
		} else if anyIn(alt, nv) {
			verdict = engines.VerdictPartial
		} else {
			verdict = engines.VerdictFail
		}
	case "not_in_values":
		values := lowerAll(rStrList(rule, "values"))
		alt := lowerAll(rStrList(rule, "partial_values"))
		nv := normValue(rawValue)
		if anyIn(values, nv) {
			verdict = engines.VerdictFail
		} else if anyIn(alt, nv) {
			verdict = engines.VerdictPartial
		} else {
			verdict = engines.VerdictPass
		}
	case "tokens_banned":
		tokens := splitTokens(normValue(rawValue))
		banned := lowerAll(rStrList(rule, "banned"))
		strong := lowerAll(rStrList(rule, "required_strong"))
		var hitBanned []string
		for _, b := range banned {
			if anyIn(tokens, b) {
				hitBanned = append(hitBanned, b)
			}
		}
		if len(hitBanned) > 0 {
			verdict = engines.VerdictFail
		} else if anyIn(tokens, strong...) {
			verdict = engines.VerdictPass
		} else {
			verdict = rstr(rule, "no_strong_as")
			if verdict == "" {
				verdict = engines.VerdictPartial
			}
		}
		detail := formatDetail(rstrOr(rule, "detail_template", defaultKvDetail()), rstr(rule, "key"), rawValue)
		if len(hitBanned) > 0 {
			detail += fmt.Sprintf("（命中禁用项：%s）", strings.Join(hitBanned, "、"))
		}
		return CheckFinding{
			RuleID: rstr(rule, "id"), RuleName: rstr(rule, "name"), ItemCode: rstr(rule, "item_code"),
			Verdict: verdict, VerdictLabel: VerdictLabel(verdict), Detail: detail, Advice: rstr(rule, "advice"),
		}
	case "range":
		num, ok := toNumber(rawValue)
		lo := rFloatDefault(rule, "min", 0)
		hi := rFloatDefault(rule, "max", math.Inf(1))
		if !ok {
			verdict = engines.VerdictError
		} else if num == 0 && rBool(rule, "zero_means_fail") {
			verdict = engines.VerdictFail
		} else if num >= lo && num <= hi {
			verdict = engines.VerdictPass
		} else if num > hi {
			verdict = engines.VerdictPartial
		} else {
			verdict = engines.VerdictFail
		}
	case "ge", "le", "gt", "lt":
		num, ok := toNumber(rawValue)
		threshold := rFloatDefault(rule, "threshold", 0)
		if !ok {
			verdict = engines.VerdictError
		} else {
			pass := false
			switch op {
			case "ge":
				pass = num >= threshold
			case "gt":
				pass = num > threshold
			case "le":
				pass = num <= threshold
			case "lt":
				pass = num < threshold
			}
			verdict = engines.VerdictFail
			if pass {
				verdict = engines.VerdictPass
			}
			if verdict == engines.VerdictFail {
				// 修复 P2：partial_threshold 若为非数值（规则包数据缺陷），
				// 无保护类型断言会 panic 且该调用链无 recover（整个应用崩溃）。
				if pth, has := numericField(rule, "partial_threshold"); has {
					if (op == "ge" && num >= pth) || (op == "le" && num <= pth) {
						verdict = engines.VerdictPartial
					}
				}
			}
		}
	}

	detail := formatDetail(rstrOr(rule, "detail_template", defaultKvDetail()), rstr(rule, "key"), rawValue)
	return CheckFinding{
		RuleID: rstr(rule, "id"), RuleName: rstr(rule, "name"), ItemCode: rstr(rule, "item_code"),
		Verdict: verdict, VerdictLabel: VerdictLabel(verdict), Detail: detail, Advice: rstr(rule, "advice"),
	}
}

var tokenSplitRe = regexp.MustCompile(`[^a-z0-9.]+`)

func splitTokens(norm string) []string {
	var out []string
	for _, t := range tokenSplitRe.Split(norm, -1) {
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func lowerAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}

func anyIn(list []string, targets ...string) bool {
	for _, item := range list {
		for _, t := range targets {
			if item == t {
				return true
			}
		}
	}
	return false
}

func rstrOr(rule map[string]any, key, def string) string {
	if v := rstr(rule, key); v != "" {
		return v
	}
	return def
}

func evalContainsRule(rule map[string]any, f *facts) CheckFinding {
	pattern := rstr(rule, "pattern")
	found := false
	if pattern != "" {
		re, err := regexp.Compile("(?i)" + pattern)
		if err == nil {
			found = re.MatchString(f.raw)
		}
		// 编译失败（RE2 不支持语法）→ 视为未发现，降级语义
	}
	missingAs := rstr(rule, "missing_as")
	if missingAs == "" {
		missingAs = engines.VerdictPartial
	}
	verdict := missingAs
	if found {
		verdict = engines.VerdictPass
	}
	name := rstr(rule, "name")
	if name == "" {
		name = pattern
	}
	detail := fmt.Sprintf("未发现特征「%s」，请人工核实", name)
	if found {
		detail = fmt.Sprintf("已发现特征「%s」", name)
	}
	return CheckFinding{
		RuleID: rstr(rule, "id"), RuleName: rstr(rule, "name"), ItemCode: rstr(rule, "item_code"),
		Verdict: verdict, VerdictLabel: VerdictLabel(verdict), Detail: detail, Advice: rstr(rule, "advice"),
	}
}

var mysqlSystemUsers = map[string]bool{
	"root": true, "mysql.sys": true, "mysql.session": true, "mysql.infoschema": true,
	"mysql.infra": true, "mysql": true, "debian-sys-maint": true,
}

// matchAccountRow 账号规则单行条件匹配（列名小写、值宽松比较）。
func matchAccountRow(rule map[string]any, row map[string]string) bool {
	if cond, ok := rule["row_condition"].(map[string]any); ok {
		for col, expectedAny := range cond {
			expected := fmt.Sprintf("%v", expectedAny)
			actual := strings.ToLower(strings.TrimSpace(row[strings.ToLower(col)]))
			el := strings.ToLower(expected)
			switch el {
			case "__empty__":
				if actual != "" {
					return false
				}
			case "__not_empty__":
				if actual == "" {
					return false
				}
			default:
				if actual != el {
					return false
				}
			}
		}
	}
	if excludes, ok := rule["row_condition_excludes"].(map[string]any); ok {
		for col, bannedAny := range excludes {
			var banned []string
			if list, ok2 := bannedAny.([]any); ok2 {
				for _, b := range list {
					banned = append(banned, strings.ToLower(fmt.Sprintf("%v", b)))
				}
			}
			actual := strings.ToLower(strings.TrimSpace(row[strings.ToLower(col)]))
			for _, b := range banned {
				if actual == b {
					return false
				}
			}
		}
	}
	return true
}

func evalTableRowsRule(rule map[string]any, f *facts) CheckFinding {
	base := func(verdict, detail string) CheckFinding {
		return CheckFinding{
			RuleID: rstr(rule, "id"), RuleName: rstr(rule, "name"), ItemCode: rstr(rule, "item_code"),
			Verdict: verdict, VerdictLabel: VerdictLabel(verdict), Detail: detail, Advice: rstr(rule, "advice"),
		}
	}
	// 条件列缺失 → 降级需人工核查（禁止把缺失列误判为空值违规）
	checkCols := map[string]bool{}
	if cond, ok := rule["row_condition"].(map[string]any); ok {
		for col := range cond {
			checkCols[col] = true
		}
	}
	if excl, ok := rule["row_condition_excludes"].(map[string]any); ok {
		for col := range excl {
			checkCols[col] = true
		}
	}
	columns := map[string]bool{}
	for _, c := range f.columns {
		columns[c] = true
	}
	for col := range checkCols {
		if !columns[strings.ToLower(col)] {
			return base(engines.VerdictNotFound,
				fmt.Sprintf("文件缺少判定所需列「%s」，请确认导出内容后人工核查", col))
		}
	}
	var hits []string
	for _, row := range f.rows {
		if matchAccountRow(rule, row) {
			ident := firstNonEmpty(row["user"], row["username"], row["name"], "?")
			host := row["host"]
			if host != "" {
				hits = append(hits, ident+"@"+host)
			} else {
				hits = append(hits, ident)
			}
		}
	}
	if len(hits) == 0 {
		// Python pass 分支不携带 advice（与 fail 分支不同）
		return CheckFinding{
			RuleID: rstr(rule, "id"), RuleName: rstr(rule, "name"), ItemCode: rstr(rule, "item_code"),
			Verdict: engines.VerdictPass, VerdictLabel: VerdictLabel(engines.VerdictPass),
			Detail: "未发现命中该风险的账号记录",
		}
	}
	sample := strings.Join(hits[:minInt(len(hits), 5)], "、")
	if len(hits) > 5 {
		sample += "…"
	}
	verdict := rstr(rule, "hit_verdict")
	if verdict == "" {
		verdict = engines.VerdictFail
	}
	return base(verdict, fmt.Sprintf("命中 %d 个账号：%s", len(hits), sample))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return vals[len(vals)-1]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func evalSQLRule(rule map[string]any, f *facts) CheckFinding {
	kind := rstr(rule, "sql_kind")
	if kind == "" {
		kind = "create_user"
	}
	check := rstr(rule, "check")
	var issues []string
	if kind == "create_user" {
		for _, u := range f.createUsers {
			if (check == "" || check == "empty_password") && u.Password == "" {
				issues = append(issues, fmt.Sprintf("%s@%s（空口令）", u.User, u.Host))
			}
			if (check == "" || check == "wild_host") && (u.Host == "%" || u.Host == "*") {
				issues = append(issues, fmt.Sprintf("%s@%s（允许任意主机连接）", u.User, u.Host))
			}
		}
	} else if kind == "grant" {
		superRe := regexp.MustCompile(`\bSUPER\b`)
		for _, g := range f.grants {
			privs := strings.ToUpper(g.Privileges)
			if strings.Contains(privs, "ALL PRIVILEGES") || superRe.MatchString(privs) {
				issues = append(issues, fmt.Sprintf("%s@%s（%s 高权限授予）", g.User, g.Host, g.Object))
			}
		}
	}
	if len(issues) == 0 {
		// Python pass 分支不携带 advice
		return CheckFinding{
			RuleID: rstr(rule, "id"), RuleName: rstr(rule, "name"), ItemCode: rstr(rule, "item_code"),
			Verdict: engines.VerdictPass, VerdictLabel: VerdictLabel(engines.VerdictPass),
			Detail: "未发现命中该风险的账号语句",
		}
	}
	sample := strings.Join(dedupe(issues[:minInt(len(issues), 5)]), "；")
	verdict := rstr(rule, "hit_verdict")
	if verdict == "" {
		verdict = engines.VerdictFail
	}
	return CheckFinding{
		RuleID: rstr(rule, "id"), RuleName: rstr(rule, "name"), ItemCode: rstr(rule, "item_code"),
		Verdict: verdict, VerdictLabel: VerdictLabel(verdict),
		Detail: fmt.Sprintf("命中 %d 处：%s", len(issues), sample), Advice: rstr(rule, "advice"),
	}
}

func dedupe(in []string) []string {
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

func evalLogRule(rule map[string]any, f *facts) CheckFinding {
	base := func(verdict, detail string) CheckFinding {
		return CheckFinding{
			RuleID: rstr(rule, "id"), RuleName: rstr(rule, "name"), ItemCode: rstr(rule, "item_code"),
			Verdict: verdict, VerdictLabel: VerdictLabel(verdict), Detail: detail, Advice: rstr(rule, "advice"),
		}
	}
	kind := rstr(rule, "log_check")
	switch kind {
	case "time_span_days":
		if len(f.dates) < 2 {
			return base(engines.VerdictNotFound, "样本中未解析出足够的时间戳，无法核算留存跨度")
		}
		first, last := f.dates[0], f.dates[len(f.dates)-1]
		span := civilDayDiff(first, last)
		minDays := int(rFloatDefault(rule, "min_days", 180))
		if span >= minDays {
			return base(engines.VerdictPass, fmt.Sprintf("样本时间跨度 %d 天，满足 %d 天留存要求", span, minDays))
		}
		return base(engines.VerdictPartial, fmt.Sprintf(
			"样本时间跨度仅 %d 天，不足 %d 天；样本导出范围有限时请人工核实系统实际留存策略", span, minDays))
	case "required_columns":
		if len(f.columns) == 0 {
			return base(engines.VerdictNotFound, "样本非表格日志，无法进行要素列检查，请人工核实记录内容")
		}
		required := rStrList(rule, "required")
		var hit, miss []string
		for _, elem := range required {
			aliases := logColAlias[elem]
			if aliases == nil {
				aliases = map[string]bool{elem: true}
			}
			found := false
			for _, col := range f.columns {
				if aliases[col] {
					found = true
					break
				}
			}
			if found {
				hit = append(hit, elem)
			} else {
				miss = append(miss, elem)
			}
		}
		if len(miss) == 0 {
			return base(engines.VerdictPass, fmt.Sprintf("日志要素齐全：%s", strings.Join(hit, "、")))
		}
		if len(hit) > 0 {
			return base(engines.VerdictPartial, fmt.Sprintf("已包含要素：%s；缺失要素：%s",
				strings.Join(hit, "、"), strings.Join(miss, "、")))
		}
		// Python 此分支取 set(list(columns))[:8]（集合序不稳定）；Go 按原序取前 8（确定性）
		head := f.columns
		if len(head) > 8 {
			head = head[:8]
		}
		return base(engines.VerdictPartial, fmt.Sprintf(
			"未识别出评估要素列（表头：%s），请人工核对", strings.Join(head, "、")))
	case "has_rows":
		minRows := int(rFloatDefault(rule, "min_rows", 1))
		if f.rowsCount >= minRows {
			return base(engines.VerdictPass, fmt.Sprintf("样本包含 %d 条审计记录，审计日志在持续产生", f.rowsCount))
		}
		return base(engines.VerdictPartial, "样本中未发现结构化审计记录，请人工核实审计开启情况")
	case "failure_events":
		if f.failureEvents > 0 {
			return base(engines.VerdictPass, fmt.Sprintf(
				"样本中发现 %d 处登录失败/鉴权失败记录，异常行为已被审计捕获", f.failureEvents))
		}
		return base(engines.VerdictPartial,
			"样本中未发现登录失败类记录，请人工核实监控告警能力（样本范围有限时不代表缺失）")
	}
	return base(engines.VerdictError, fmt.Sprintf("未知日志核查类型：%s", kind))
}

// civilDayDiff 两个 yyyy-mm-dd 日期的天数差（last-first）。
func civilDayDiff(first, last string) int {
	fy, fm, fd := parseCivil(first)
	ly, lm, ld := parseCivil(last)
	t1 := time.Date(fy, time.Month(fm), fd, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(ly, time.Month(lm), ld, 0, 0, 0, 0, time.UTC)
	return int(t2.Sub(t1).Hours() / 24)
}

func parseCivil(s string) (int, int, int) {
	parts := strings.Split(s, "-")
	y, _ := strconv.Atoi(parts[0])
	m, _ := strconv.Atoi(parts[1])
	d, _ := strconv.Atoi(parts[2])
	return y, m, d
}

// numericField 安全读取规则字段中的数值（float64 直取；数值字符串解析；
// 其余类型返回 has=false）。修复：原先 pt.(float64) 无保护断言，规则包
// 含非数值 partial_threshold 时 panic 且调用链无 recover（应用崩溃）。
func numericField(rule map[string]any, key string) (float64, bool) {
	v, ok := rule[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(n), 64); err == nil {
			return f, true
		}
	}
	return 0, false
}
