package services

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"dsra-go/repositories"
)

// WhitelistService 白名单管理（误报抑制与例外管理）。
type WhitelistService struct {
	repo  *repositories.WhitelistRepo
	audit *AuditService
}

// AddRule 新增白名单规则（写审计）。
func (s *WhitelistService) AddRule(userID int64, ruleType, pattern, note string,
	effectiveFrom, effectiveUntil string, ip string) (int64, error) {
	switch ruleType {
	case "ip", "port", "url", "regex":
	default:
		return 0, fmt.Errorf("规则类型仅支持 ip/port/url/regex")
	}
	if strings.TrimSpace(pattern) == "" {
		return 0, fmt.Errorf("规则内容不能为空")
	}
	if ruleType == "ip" {
		if net.ParseIP(pattern) == nil && !strings.Contains(pattern, "/") {
			return 0, fmt.Errorf("IP 规则须为合法地址或 CIDR")
		}
	}
	if ruleType == "port" {
		if _, err := strconv.Atoi(pattern); err != nil {
			return 0, fmt.Errorf("端口规则须为数字")
		}
	}
	w := &repositories.WhitelistRule{
		RuleType: ruleType, Pattern: strings.TrimSpace(pattern), Note: note,
		EffectiveFrom: effectiveFrom, EffectiveUntil: effectiveUntil,
	}
	id, err := s.repo.AddWhitelistRule(w)
	if err != nil {
		return 0, err
	}
	s.audit.Log(userID, "新增", "白名单",
		fmt.Sprintf("白名单规则（%s：%s）新增，备注：%s", ruleType, pattern, note), "成功", ip)
	return id, nil
}

// ListRules 规则列表（当前项目 + 全局）。
func (s *WhitelistService) ListRules(projectID int64) ([]repositories.WhitelistRule, error) {
	return s.repo.ListWhitelistRules(projectID)
}

// DeleteRule 删除规则（写审计）。
func (s *WhitelistService) DeleteRule(userID int64, id, projectID int64, ip string) error {
	if err := s.repo.DeleteWhitelistRule(id, projectID); err != nil {
		return err
	}
	s.audit.Log(userID, "删除", "白名单",
		fmt.Sprintf("白名单规则 ID=%d 删除（项目 %d）", id, projectID), "成功", ip)
	return nil
}

// ---------------------------------------------------------------------------
// 匹配器（扫描抑制；命中计数批量回写）
// ---------------------------------------------------------------------------

// whitelistMatcher 线程安全的扫描期抑制器。
type whitelistMatcher struct {
	mu    sync.Mutex
	rules []repositories.WhitelistRule
	hits  map[int64]int
	today time.Time
	// regex 编译缓存（键 = 规则 ID int64）
	regexCache map[int64]*regexp.Regexp
}

func (m *whitelistMatcher) inWindow(w repositories.WhitelistRule) bool {
	today := m.today.Format("2006-01-02")
	if w.EffectiveFrom != "" && today < w.EffectiveFrom {
		return false
	}
	if w.EffectiveUntil != "" && today > w.EffectiveUntil {
		return false
	}
	return true
}

func (m *whitelistMatcher) matchIP(w repositories.WhitelistRule, ip string) bool {
	if w.Pattern == ip {
		return true
	}
	if strings.Contains(w.Pattern, "/") {
		if _, ipnet, err := net.ParseCIDR(w.Pattern); err == nil && ipnet.Contains(net.ParseIP(ip)) {
			return true
		}
	}
	return false
}

// SuppressIP 判定主机是否被抑制。
func (m *whitelistMatcher) SuppressIP(ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.rules {
		w := m.rules[i]
		if w.RuleType != "ip" {
			continue
		}
		if m.inWindow(w) && m.matchIP(w, ip) {
			m.hits[w.ID]++
			return true
		}
	}
	return false
}

// SuppressPort 判定 ip:port 是否被抑制（port/regex 规则）。
func (m *whitelistMatcher) SuppressPort(ip string, port int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	target := net.JoinHostPort(ip, strconv.Itoa(port))
	for i := range m.rules {
		w := m.rules[i]
		if !m.inWindow(w) {
			continue
		}
		if w.RuleType == "port" {
			if p, err := strconv.Atoi(w.Pattern); err == nil && p == port {
				m.hits[w.ID]++
				return true
			}
		}
		if w.RuleType == "regex" {
			re, ok := m.regexCache[w.ID]
			if !ok {
				var err error
				re, err = regexp.Compile(w.Pattern)
				if err != nil {
					continue
				}
				m.regexCache[w.ID] = re
			}
			if re.MatchString(target) {
				m.hits[w.ID]++
				return true
			}
		}
	}
	return false
}

// hitIDs 汇总命中规则（计数回写）。
func (m *whitelistMatcher) hitIDs() []int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []int64
	for id := range m.hits {
		out = append(out, id)
	}
	return out
}

// BuildMatcher 加载启用规则构建扫描抑制器（projectID=0 全局，>0 含项目专属）。
func (s *WhitelistService) BuildMatcher(projectID int64) (*whitelistMatcher, error) {
	rules, err := s.repo.ListWhitelistRules(projectID)
	if err != nil {
		return nil, err
	}
		m := &whitelistMatcher{
			rules: rules, hits: map[int64]int{},
			today: time.Now(), regexCache: map[int64]*regexp.Regexp{},
		}
	return m, nil
}

// CommitHits 批量回写命中计数（扫描结束后调用）。
func (s *WhitelistService) CommitHits(m *whitelistMatcher) {
	for _, id := range m.hitIDs() {
		s.repo.IncrementHit(id)
	}
}

