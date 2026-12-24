package layera

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"dsra-go/engines"
)

// ---------------------------------------------------------------------------
// 引擎入口（对齐 Python run_check：任何异常降级为 error 级 finding，不抛出）
// ---------------------------------------------------------------------------

const maxParseBytes = 20 << 20 // 与 Python MAX_PARSE_BYTES 一致

// ruleSetFile 规则集文件（rules/*.json 直接作为数据复用）。
type ruleSetFile struct {
	RuleSet         string           `json:"rule_set"`
	CheckType       string           `json:"check_type"`
	Version         string           `json:"version"`
	ParserType      string           `json:"parser_type"`
	FilePatterns    []string         `json:"file_patterns"`
	ContentPatterns []string         `json:"content_patterns"`
	Rules           []map[string]any `json:"rules"`
	file            string
}

// loadRuleSets 加载 rules 目录全部规则集（损坏文件跳过，按文件名排序）。
func loadRuleSets(rulesDir string) []ruleSetFile {
	var out []ruleSetFile
	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		return out
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(rulesDir, name))
		if err != nil {
			continue
		}
		var rs ruleSetFile
		if json.Unmarshal(data, &rs) != nil || rs.RuleSet == "" {
			continue // 损坏或非规则集文件（如 sensitive_patterns.json）跳过
		}
		rs.file = name
		out = append(out, rs)
	}
	return out
}

// ruleApplicable 扩展名白名单 + 内容特征嗅探。
func ruleApplicable(rs ruleSetFile, textHead, fileExt string) bool {
	extOK := true
	if len(rs.FilePatterns) > 0 {
		extOK = false
		for _, p := range rs.FilePatterns {
			p = strings.ToLower(p)
			if fileExt == p || strings.TrimPrefix(fileExt, ".") == strings.TrimPrefix(p, ".") {
				extOK = true
				break
			}
		}
	}
	if !extOK {
		return false
	}
	if len(rs.ContentPatterns) == 0 {
		return true
	}
	for _, p := range rs.ContentPatterns {
		re, err := regexpCompileCI(p)
		if err != nil {
			continue // RE2 不支持的特征降级为不可判定（不阻断其它规则集）
		}
		if re.MatchString(textHead) {
			return true
		}
	}
	return false
}

func ruleTypeEvaluator(ruleType string) func(map[string]any, *facts) CheckFinding {
	switch ruleType {
	case "kv":
		return evalKvRule
	case "contains":
		return evalContainsRule
	case "table_rows":
		return evalTableRowsRule
	case "sql":
		return evalSQLRule
	case "log":
		return evalLogRule
	}
	return nil
}

// RunCheckFile 对单个取证文件执行技术核查（对齐 Python run_check）。
func RunCheckFile(filePath, rulesDir string) *TechCheckResult {
	result := &TechCheckResult{FileName: filepath.Base(filePath)}

	hash, err := sha256File(filePath)
	if err != nil {
		result.FileError = fmt.Sprintf("文件读取失败：%v", err)
		result.Findings = append(result.Findings, CheckFinding{
			RuleID: "FILE-ERR", RuleName: "文件读取", Verdict: engines.VerdictError,
			VerdictLabel: VerdictLabel(engines.VerdictError), Detail: result.FileError,
			Advice: "请确认文件未被占用或损坏后重试",
		})
		return result
	}
	result.FileHash = hash

	st, err := os.Stat(filePath)
	if err != nil {
		result.FileError = fmt.Sprintf("文件读取失败：%v", err)
		result.Findings = append(result.Findings, CheckFinding{
			RuleID: "FILE-ERR", RuleName: "文件读取", Verdict: engines.VerdictError,
			VerdictLabel: VerdictLabel(engines.VerdictError), Detail: result.FileError,
			Advice: "请确认文件未被占用或损坏后重试",
		})
		return result
	}
	if st.Size() > maxParseBytes {
		result.FileError = fmt.Sprintf("文件超过解析上限（%dMB）", maxParseBytes/(1024*1024))
		result.Findings = append(result.Findings, CheckFinding{
			RuleID: "FILE-BIG", RuleName: "文件超限", Verdict: engines.VerdictError,
			VerdictLabel: VerdictLabel(engines.VerdictError), Detail: result.FileError,
			Advice: "请拆分或压缩取证文件后再导入",
		})
		return result
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		result.FileError = fmt.Sprintf("文件解析失败：%v", err)
		result.Findings = append(result.Findings, CheckFinding{
			RuleID: "FILE-ERR", RuleName: "文件解析", Verdict: engines.VerdictError,
			VerdictLabel: VerdictLabel(engines.VerdictError), Detail: result.FileError,
			Advice: "请确认文件编码与完整性",
		})
		return result
	}
	text := readTextLoose(raw)

	ruleSets := loadRuleSets(rulesDir)
	if len(ruleSets) == 0 {
		result.Findings = append(result.Findings, CheckFinding{
			RuleID: "RULES-MISSING", RuleName: "规则库", Verdict: engines.VerdictError,
			VerdictLabel: VerdictLabel(engines.VerdictError),
			Detail:       "未找到可用的规则库（rules 目录为空或不可读）",
			Advice:       "请检查安装目录 rules 文件夹",
		})
		return result
	}

	fileExt := strings.ToLower(filepath.Ext(result.FileName))
	textHead := text
	if len(textHead) > 65536 {
		textHead = textHead[:65536]
	}
	var versions, checkTypes []string

	for _, rs := range ruleSets {
		if !ruleApplicable(rs, textHead, fileExt) {
			continue
		}
		parser, perr := parserFor(rs.ParserType)
		if perr != nil {
			continue
		}
		facts := parser(text)

		result.RuleSetNames = append(result.RuleSetNames, rs.RuleSet)
		if rs.Version != "" {
			versions = append(versions, rs.Version)
		}
		ct := rs.CheckType
		if ct == "" {
			ct = "unknown"
		}
		checkTypes = append(checkTypes, ct)

		for _, rule := range rs.Rules {
			rtype := rstr(rule, "type")
			ev := ruleTypeEvaluator(rtype)
			if ev == nil {
				continue
			}
			result.Findings = append(result.Findings, ev(rule, facts))
		}
	}

	result.RuleSetVersion = dedupeJoin(versions)
	if result.RuleSetVersion == "" {
		result.RuleSetVersion = "unknown"
	}
	result.CheckType = dedupeJoin(checkTypes)
	if result.CheckType == "" {
		result.CheckType = "unknown"
	}

	if len(result.RuleSetNames) == 0 && len(result.Findings) == 0 {
		result.Findings = append(result.Findings, CheckFinding{
			RuleID: "UNKNOWN-FILE", RuleName: "文件识别", Verdict: engines.VerdictNotFound,
			VerdictLabel: VerdictLabel(engines.VerdictNotFound),
			Detail:       "未识别出与该文件匹配的核查规则集",
			Advice:       "请确认导入的是受支持的取证文件（数据库配置、密码策略导出、账号清单等）",
		})
	}
	return result
}

func dedupeJoin(in []string) string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return strings.Join(out, ";")
}

// TechCheckFileEngine 层次 A 取证文件核查引擎（A1/A2/A4 通用入口）。
type TechCheckFileEngine struct {
	RulesDir string
}

// Spec 引擎描述。
func (e *TechCheckFileEngine) Spec() engines.EngineSpec {
	return engines.EngineSpec{
		ID:           "tech_check_file",
		Layer:        engines.LayerA,
		Version:      "1.0.0",
		Capabilities: []string{"file_scan", "config_baseline", "account_privilege", "log_sample"},
		RulesDep: []string{
			"baseline_config_mysql", "baseline_config_windows",
			"account_privilege_mysql", "account_sql_dump", "account_windows",
			"tls_config", "log_sample",
		},
		RequiresAuth: false,
	}
}

// Run 执行核查（Target 为取证文件路径）。
func (e *TechCheckFileEngine) Run(ctx engines.RunContext) (*engines.EngineResult, error) {
	rulesDir := e.RulesDir
	if rulesDir == "" {
		rulesDir = rulesDirEnv()
	}
	res := RunCheckFile(ctx.Target, rulesDir)
	if ctx.Progress != nil {
		ctx.Progress(100, "check complete")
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

// rulesDirEnv 规则目录解析：环境变量 > 相对 "rules"（对齐 get_rules_dir 语义，
// PyInstaller 解包目录场景在打包配置中注入环境变量）。
func rulesDirEnv() string {
	if v := os.Getenv("DSRA_RULES_DIR"); v != "" {
		return v
	}
	return "rules"
}


