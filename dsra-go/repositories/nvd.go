package repositories

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// NVDRepo NVD 漏洞库仓储（离线导入 + CPE 匹配查询）。
type NVDRepo struct{ db *sql.DB }

// NewNVDRepo 构造。
func NewNVDRepo(db *sql.DB) *NVDRepo { return &NVDRepo{db: db} }

// UpsertCVE 写入/更新单条 CVE（cpeJSON 保存该 CVE 的全部 cpe_match 条目原文）。
func (r *NVDRepo) UpsertCVE(cveID, description, published, cpeJSON string) error {
	_, err := r.db.Exec(`INSERT INTO nvd_cves (cve_id, description, published, cpe_json)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(cve_id) DO UPDATE SET
			description=excluded.description,
			published=excluded.published,
			cpe_json=excluded.cpe_json`,
		cveID, description, published, cpeJSON)
	if err != nil {
		return fmt.Errorf("upsert cve %s: %w", cveID, err)
	}
	return nil
}

// CountNVD 漏洞库条数。
func (r *NVDRepo) CountNVD() (int, error) {
	var n int
	err := r.db.QueryRow("SELECT COUNT(*) FROM nvd_cves").Scan(&n)
	return n, err
}

// cpeMatchEntry 单条 cpe_match（含版本区间属性）。
type cpeMatchEntry struct {
	CPE23Uri              string  `json:"cpe23Uri"`
	VersionStartIncluding *string `json:"versionStartIncluding"`
	VersionEndIncluding   *string `json:"versionEndIncluding"`
	VersionStartExcluding *string `json:"versionStartExcluding"`
	VersionEndExcluding   *string `json:"versionEndExcluding"`
}

// CVEHit CPE 匹配命中。
type CVEHit struct {
	CVEID       string `json:"cve_id"`
	Description string `json:"description"`
}

// QueryByCPE 按 product+version 匹配（Go 侧逐条解析 cpe_json 匹配 cpe_match）。
// 匹配口径：product 相等（忽略大小写）且版本满足约束（* 任意 / 等值 / 区间）；
// 无约束且版本不等 → 保守不命中（转人工，避免误报）。
func (r *NVDRepo) QueryByCPE(product, version string, limit int) ([]CVEHit, error) {
	rows, err := r.db.Query("SELECT cve_id, description, cpe_json FROM nvd_cves ORDER BY cve_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CVEHit{}
	for rows.Next() {
		var id, desc, cpeJSON string
		if err := rows.Scan(&id, &desc, &cpeJSON); err != nil {
			return nil, err
		}
		var entries []cpeMatchEntry
		if json.Unmarshal([]byte(cpeJSON), &entries) != nil {
			continue
		}
		for _, m := range entries {
			if cpeProductOf(m.CPE23Uri) == strings.ToLower(product) &&
				cpeVersionMatch(m, version) {
				out = append(out, CVEHit{CVEID: id, Description: desc})
				break
			}
		}
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}


// ---------------------------------------------------------------------------
// KEV（在野利用标注，D16）与 CNVD/CNNVD 兼容导入（D17）
// ---------------------------------------------------------------------------

// KEVEntry CISA KEV 条目（解析口径与 Python nvd_engine.import_kev_file 一致）。
type KEVEntry struct {
	CVEID      string `json:"cve_id"`
	DateAdded  string `json:"date_added"`
	Ransomware bool   `json:"ransomware"`
}

// MarkKEV KEV 打标：已在库 CVE 置 kev=1；库外记录插入占位行。
// 返回处理的条目数（对齐 Python repositories.nvd.mark_kev）。
func (r *NVDRepo) MarkKEV(entries []KEVEntry) (int, error) {
	marked := 0
	for _, e := range entries {
		res, err := r.db.Exec("UPDATE nvd_cves SET kev = 1 WHERE cve_id = ?", e.CVEID)
		if err != nil {
			return marked, err
		}
		if affected, _ := res.RowsAffected(); affected == 0 {
			desc := "CISA KEV 在野利用漏洞"
			if e.DateAdded != "" {
				desc += fmt.Sprintf("（dateAdded=%s）", e.DateAdded)
			}
			if e.Ransomware {
				desc += "，已知勒索软件利用"
			}
			if _, err := r.db.Exec(
				"INSERT OR IGNORE INTO nvd_cves (cve_id, description, cpe_json, kev) "+
					"VALUES (?, ?, '[]', 1)", e.CVEID, desc); err != nil {
				return marked, err
			}
		}
		marked++
	}
	return marked, nil
}

// CountKEV KEV 标注条数。
func (r *NVDRepo) CountKEV() (int, error) {
	var n int
	err := r.db.QueryRow("SELECT COUNT(*) FROM nvd_cves WHERE kev = 1").Scan(&n)
	return n, err
}

// InsertCVECompatRow CNVD/CNNVD 兼容行导入（cpes 为 CPE 字符串数组，
// 统一转 cpe_match 存储格式，QueryByCPE 直接可匹配）。
func (r *NVDRepo) InsertCVECompatRow(cveID, description, published string, cpes []string) error {
	matches := make([]map[string]any, 0, len(cpes))
	for _, c := range cpes {
		matches = append(matches, map[string]any{"cpe23Uri": c})
	}
	cpeJSON, _ := json.Marshal(matches)
	_, err := r.db.Exec(`INSERT INTO nvd_cves (cve_id, description, published, cpe_json)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(cve_id) DO UPDATE SET
			description=excluded.description,
			published=excluded.published,
			cpe_json=CASE WHEN excluded.cpe_json != '[]' THEN excluded.cpe_json ELSE nvd_cves.cpe_json END`,
		cveID, description, published, string(cpeJSON))
	if err != nil {
		return fmt.Errorf("insert compat row %s: %w", cveID, err)
	}
	return nil
}

// NVDKeywordHit 关键字命中（CNVD 无标准 CPE 时的检索口径）。
type NVDKeywordHit struct {
	CVEID       string `json:"cve_id"`
	Description string `json:"description"`
	Published   string `json:"published"`
	KEV         bool   `json:"kev"`
}

// ListByKeyword 按 cve_id / description 关键字检索（LIKE，大小写不敏感）。
// ListKEV 返回 KEV（在野利用）且带 CPE 配置的记录（AUD-P2-09：草稿生成专用——
// 全量字典序取前 N 会把 2021+ 的 KEV 截断在时代记录里）。
func (r *NVDRepo) ListKEV(limit int) ([]NVDKeywordHit, error) {
	rows, err := r.db.Query(
		"SELECT cve_id, COALESCE(description,''), COALESCE(published,''), COALESCE(kev,0) "+
			"FROM nvd_cves WHERE kev = 1 AND cpe_json != '[]' ORDER BY cve_id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NVDKeywordHit{}
	for rows.Next() {
		var h NVDKeywordHit
		if err := rows.Scan(&h.CVEID, &h.Description, &h.Published, &h.KEV); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (r *NVDRepo) ListByKeyword(keyword string, limit int) ([]NVDKeywordHit, error) {
	pattern := "%" + strings.ToLower(keyword) + "%"
	rows, err := r.db.Query(
		"SELECT cve_id, COALESCE(description,''), COALESCE(published,''), COALESCE(kev,0) "+
			"FROM nvd_cves WHERE LOWER(cve_id) LIKE ? OR LOWER(COALESCE(description,'')) LIKE ? "+
			"ORDER BY cve_id LIMIT ?", pattern, pattern, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NVDKeywordHit{}
	for rows.Next() {
		var h NVDKeywordHit
		if err := rows.Scan(&h.CVEID, &h.Description, &h.Published, &h.KEV); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func cpeProductOf(cpe23 string) string {
	parts := strings.Split(cpe23, ":")
	if len(parts) < 5 {
		return ""
	}
	return strings.ToLower(strings.Trim(parts[4], "\\\""))
}

func cpeVersionOf(cpe23 string) string {
	parts := strings.Split(cpe23, ":")
	if len(parts) > 5 {
		return strings.Trim(parts[5], "\\\"")
	}
	return ""
}

// cpeVersionMatch 版本约束匹配：* 任意；等值；区间属性。
func cpeVersionMatch(m cpeMatchEntry, version string) bool {
	cpeVer := cpeVersionOf(m.CPE23Uri)
	if cpeVer == "*" || cpeVer == "-" {
		return true
	}
	if version != "" && compareVersion(version, cpeVer) == 0 {
		return true
	}
	if version == "" {
		return false
	}
	hasRange := m.VersionStartIncluding != nil || m.VersionEndIncluding != nil ||
		m.VersionStartExcluding != nil || m.VersionEndExcluding != nil
	if !hasRange {
		return false // 无区间且不等：保守不命中（转人工）
	}
	if m.VersionStartIncluding != nil && compareVersion(version, *m.VersionStartIncluding) < 0 {
		return false
	}
	if m.VersionStartExcluding != nil && compareVersion(version, *m.VersionStartExcluding) <= 0 {
		return false
	}
	if m.VersionEndIncluding != nil && compareVersion(version, *m.VersionEndIncluding) > 0 {
		return false
	}
	if m.VersionEndExcluding != nil && compareVersion(version, *m.VersionEndExcluding) >= 0 {
		return false
	}
	return true
}

// compareVersion 数值化版本比较（按 '.'/'-'/'_' 分段逐段数值比较，缺失段补 0）。
func compareVersion(a, b string) int {
	pa := splitVersionNums(a)
	pb := splitVersionNums(b)
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(pa) {
			av = pa[i]
		}
		if i < len(pb) {
			bv = pb[i]
		}
		if av != bv {
			if av < bv {
				return -1
			}
			return 1
		}
	}
	return 0
}

func splitVersionNums(s string) []int {
	out := []int{}
	cur := 0
	// 修复 P3：超长数字段累加回绕为负导致比较错乱，封顶钳制保证确定性。
	const capNum = int(^uint32(0) >> 1) // 2^31-1
	for _, r := range s {
		if r >= '0' && r <= '9' {
			if cur < capNum {
				cur = cur*10 + int(r-'0')
				if cur > capNum {
					cur = capNum
				}
			}
		} else {
			out = append(out, cur)
			cur = 0
		}
	}
	out = append(out, cur)
	return out
}
