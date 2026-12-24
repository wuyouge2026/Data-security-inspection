package privacygraph

// privacygraph —— 权限图谱（成熟 DSPM 口径 "who has access to what"，第七轮 C-9）：
//   - 图构建：身份（账号）-权限-数据对象（库/表/业务系统）三类节点与关系边；
//   - 过度授权自动判定（草稿，须人工复核——INV-2）：
//     ALL PRIVILEGES / GRANT OPTION / 匿名账号 / 生产库非 DBA 写权限 / 跨库全权限。
//   - 数据源：层次 A 账号清单核查 findings（raw_ref/summary 中的账号与权限文本）+ 资产台账。

import (
	"fmt"
	"sort"
	"strings"
)

// NodeKind 节点类型。
type NodeKind string

const (
	NodeIdentity NodeKind = "identity" // 身份/账号
	NodePrivilege NodeKind = "privilege" // 权限/角色
	NodeDataObject NodeKind = "data"    // 数据对象（库/表/系统）
)

// GraphNode 图节点。
type GraphNode struct {
	ID   string   `json:"id"`
	Kind NodeKind `json:"kind"`
	Label string  `json:"label"`
	Detail string `json:"detail,omitempty"`
}

// GraphEdge 关系边。
type GraphEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Label  string `json:"label,omitempty"` // has_privilege | accesses | owner
	Risky  bool   `json:"risky,omitempty"`
}

// OverreachFinding 过度授权发现（草稿判定，须人工复核）。
type OverreachFinding struct {
	Identity string `json:"identity"`
	Object   string `json:"object,omitempty"`
	RuleID   string `json:"rule_id"`
	Verdict  string `json:"verdict"` // fail（草稿）
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

// PrivilegeGraph 权限图谱。
type PrivilegeGraph struct {
	Nodes   []GraphNode        `json:"nodes"`
	Edges   []GraphEdge        `json:"edges"`
	Findings []OverreachFinding `json:"findings"`
	Stats   map[string]int     `json:"stats"`
}

// GrantEntry 账号授权条目（从账号清单/GRANT 语句解析结果传入）。
type GrantEntry struct {
	Account   string `json:"account"`    // 身份（如 root / app_user / ''=匿名）
	Privilege string `json:"privilege"`  // ALL PRIVILEGES | SELECT | INSERT | GRANT OPTION | dba ...
	Database  string `json:"database"`   // 数据对象（库/表/系统名）
	Host      string `json:"host,omitempty"`
	Production bool  `json:"production"` // 是否生产库
}

// BuildPrivilegeGraph 构建权限图谱并执行过度授权判定。
func BuildPrivilegeGraph(grants []GrantEntry) *PrivilegeGraph {
	g := &PrivilegeGraph{
		Nodes: []GraphNode{}, Edges: []GraphEdge{}, Findings: []OverreachFinding{},
		Stats: map[string]int{"identities": 0, "privileges": 0, "objects": 0, "edges": 0, "findings": 0},
	}
	nodeID := map[string]string{}
	addNode := func(kind NodeKind, label, detail string) string {
		key := string(kind) + ":" + label
		if id, ok := nodeID[key]; ok {
			return id
		}
		id := fmt.Sprintf("%s-%d", kind, len(nodeID)+1)
		nodeID[key] = id
		g.Nodes = append(g.Nodes, GraphNode{ID: id, Kind: kind, Label: label, Detail: detail})
		g.Stats[string(kind)+"s"]++
		return id
	}

	overreachRules := []struct {
		match     func(p string) bool
		ruleID    string
		severity  string
		summary   string
	}{
		{func(p string) bool { return strings.Contains(strings.ToUpper(p), "ALL PRIVILEGES") },
			"PG-OVER-ALL", "high", "账号持有 ALL PRIVILEGES 全库权限（最小权限原则违反）"},
		{func(p string) bool { return strings.Contains(strings.ToUpper(p), "GRANT OPTION") },
			"PG-OVER-GRANT", "high", "账号持有 GRANT OPTION（可转授权限，权限扩散风险）"},
		{func(p string) bool { return strings.TrimSpace(strings.ToLower(p)) == "all" || p == "%@%" },
			"PG-OVER-ANON", "critical", "匿名/通配账号存在（任意主机可连接）"},
	}

	seen := map[string]bool{}
	for _, gr := range grants {
		acct := strings.TrimSpace(gr.Account)
		if acct == "" {
			acct = "(匿名)"
		}
		identID := addNode(NodeIdentity, acct, gr.Host)
		// 数据对象
		obj := gr.Database
		if obj == "" {
			obj = "全局"
		}
		if gr.Production && !strings.Contains(obj, "生产") {
			obj += "（生产）"
		}
		objID := addNode(NodeDataObject, obj, "")

		upper := strings.ToUpper(gr.Privilege)
		privLabel := strings.TrimSpace(gr.Privilege)
		if privLabel == "" {
			privLabel = "UNKNOWN"
		}
		privID := addNode(NodePrivilege, privLabel, "")

		// 判定过度授权
		risky := false
		verdict := ""
		for _, rule := range overreachRules {
			if rule.match(gr.Privilege) || rule.match(acct) {
				risky = true
				verdict = rule.summary
				break
			}
		}
		// 生产库写权限给非 DBA 账号
		if !risky && gr.Production &&
			(strings.Contains(upper, "INSERT") || strings.Contains(upper, "UPDATE") ||
				strings.Contains(upper, "DELETE") || strings.Contains(upper, "WRITE")) &&
			!strings.Contains(strings.ToLower(acct), "dba") && !strings.Contains(strings.ToLower(acct), "admin") {
			risky = true
			verdict = "生产库写权限授予非 DBA 账号"
		}

		// 边：身份 → 权限 → 数据对象
		edgeKey := identID + "->" + privID + "->" + objID
		if seen[edgeKey] {
			continue
		}
		seen[edgeKey] = true
		g.Edges = append(g.Edges,
			GraphEdge{Source: identID, Target: privID, Label: "has_privilege", Risky: risky},
			GraphEdge{Source: privID, Target: objID, Label: "on", Risky: risky},
		)
		g.Stats["edges"] += 2

		if risky {
			g.Findings = append(g.Findings, OverreachFinding{
				Identity: acct, Object: obj, RuleID: verdictRuleID(verdict),
				Verdict: "fail", Severity: severityOf(verdict), Summary: verdict,
			})
		}
	}
	g.Stats["findings"] = len(g.Findings)
	return g
}

func verdictRuleID(summary string) string {
	if strings.Contains(summary, "ALL PRIVILEGES") {
		return "PG-OVER-ALL"
	}
	if strings.Contains(summary, "GRANT OPTION") {
		return "PG-OVER-GRANT"
	}
	if strings.Contains(summary, "匿名") {
		return "PG-OVER-ANON"
	}
	if strings.Contains(summary, "生产库写权限") {
		return "PG-OVER-PROD-WRITE"
	}
	return "PG-OVER-GENERIC"
}

func severityOf(summary string) string {
	if strings.Contains(summary, "匿名") {
		return "critical"
	}
	if strings.Contains(summary, "ALL PRIVILEGES") || strings.Contains(summary, "GRANT OPTION") ||
		strings.Contains(summary, "生产库写权限") {
		return "high"
	}
	return "medium"
}

// SortNodes 稳定排序（测试辅助）。
func SortNodes(g *PrivilegeGraph) {
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
}
