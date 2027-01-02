package services

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"dsra-go/repositories"
)

// NVDDataset NVD 离线数据集（CVE API 1.1 / NVD feed JSON 格式）。
type NVDDataset struct {
	CVEDataType string `json:"CVE_data_type"`
	CVEItems    []struct {
		CVE struct {
			CVEDataMeta struct {
				ID string `json:"ID"`
			} `json:"CVE_data_meta"`
			Description struct {
				DescriptionData []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"description_data"`
			} `json:"description"`
		} `json:"cve"`
		Configurations struct {
			Nodes []struct {
				CPEMatch []struct {
					Vulnerable            bool    `json:"vulnerable"`
					CPE23Uri              string  `json:"cpe23Uri"`
					VersionStartIncluding *string `json:"versionStartIncluding"`
					VersionEndIncluding   *string `json:"versionEndIncluding"`
					VersionStartExcluding *string `json:"versionStartExcluding"`
					VersionEndExcluding   *string `json:"versionEndExcluding"`
				} `json:"cpe_match"`
			} `json:"nodes"`
		} `json:"configurations"`
		PublishedDate string `json:"publishedDate"`
	} `json:"CVE_Items"`
}

// NVDService NVD 漏洞库服务（离线导入 + CPE 查询；仅离线导入，无在线同步）。
type NVDService struct {
	repo     *repositories.NVDRepo
	riskRepo *repositories.RiskRepo
	audit    *AuditService
}

// SetRiskRepo 注入风险仓储（WP3 AC-010 风险草稿落库）。
func (s *NVDService) SetRiskRepo(r *repositories.RiskRepo) { s.riskRepo = r }

// ImportFile 导入 NVD 离线 JSON（写审计）。
func (s *NVDService) ImportFile(userID int64, path, ip string) (int, error) {
	if err := errIfFileTooLarge(path, MaxVulnImportBytes, "NVD JSON"); err != nil {
		return 0, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("读取 NVD 文件失败: %w", err)
	}
	var dataset NVDDataset
	if err := json.Unmarshal(raw, &dataset); err != nil {
		return 0, fmt.Errorf("NVD JSON 解析失败: %w", err)
	}
	n := 0
	for _, item := range dataset.CVEItems {
		id := item.CVE.CVEDataMeta.ID
		if id == "" {
			continue
		}
		desc := ""
		for _, d := range item.CVE.Description.DescriptionData {
			if d.Lang == "eng" && d.Value != "" {
				desc = d.Value
				break
			}
		}
		cpeMatches := make([]map[string]any, 0, 4)
		for _, node := range item.Configurations.Nodes {
			for _, m := range node.CPEMatch {
				entry := map[string]any{"cpe23Uri": m.CPE23Uri}
				if m.VersionStartIncluding != nil {
					entry["versionStartIncluding"] = *m.VersionStartIncluding
				}
				if m.VersionEndIncluding != nil {
					entry["versionEndIncluding"] = *m.VersionEndIncluding
				}
				if m.VersionStartExcluding != nil {
					entry["versionStartExcluding"] = *m.VersionStartExcluding
				}
				if m.VersionEndExcluding != nil {
					entry["versionEndExcluding"] = *m.VersionEndExcluding
				}
				cpeMatches = append(cpeMatches, entry)
			}
		}
		cpeJSON, _ := json.Marshal(cpeMatches)
		if err := s.repo.UpsertCVE(id, desc, item.PublishedDate, string(cpeJSON)); err != nil {
			return n, err
		}
		n++
	}
	s.audit.Log(userID, "导入", "NVD 漏洞库",
		fmt.Sprintf("NVD 离线导入 %d 条 CVE（文件 %s）", n, path), "成功", ip)
	return n, nil
}

// QueryCPE 按 product+version 查询命中 CVE（评估证据引用）。
func (s *NVDService) QueryCPE(product, version string, limit int) ([]repositories.CVEHit, error) {
	return s.repo.QueryByCPE(product, version, limit)
}

// Count 总条数。
func (s *NVDService) Count() (int, error) { return s.repo.CountNVD() }

// ---------------------------------------------------------------------------
// KEV（CISA 已知在野利用漏洞，D16）与 CNVD/CNNVD 兼容导入（D17）
// ---------------------------------------------------------------------------

// kevDataset CISA KEV JSON 格式。
type kevDataset struct {
	Vulnerabilities []struct {
		CveID       string `json:"cveID"`
		DateAdded   string `json:"dateAdded"`
		// knownRansomware：Python 口径布尔键；knownRansomwareCampaignUse 为官方键
		KnownRansomware        any    `json:"knownRansomware"`
		KnownRansomwareUse     string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

// ImportKEVFile 导入 CISA KEV 离线 JSON：已在库 CVE 打标，库外插入占位行。
func (s *NVDService) ImportKEVFile(userID int64, path, ip string) (int, error) {
	if err := errIfFileTooLarge(path, MaxVulnImportBytes, "KEV JSON"); err != nil {
		return 0, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("读取 KEV 文件失败: %w", err)
	}
	var dataset kevDataset
	if err := json.Unmarshal(raw, &dataset); err != nil || len(dataset.Vulnerabilities) == 0 {
		return 0, fmt.Errorf("无法识别的 KEV 文件格式（应为 CISA known exploited vulnerabilities JSON）")
	}
	entries := make([]repositories.KEVEntry, 0, len(dataset.Vulnerabilities))
	for _, item := range dataset.Vulnerabilities {
		id := strings.TrimSpace(item.CveID)
		if id == "" {
			continue
		}
		ransom := false
		switch v := item.KnownRansomware.(type) {
		case bool:
			ransom = v
		case string:
			ransom = strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
		}
		if !ransom && strings.EqualFold(item.KnownRansomwareUse, "Known") {
			ransom = true
		}
		entries = append(entries, repositories.KEVEntry{
			CVEID: id, DateAdded: item.DateAdded, Ransomware: ransom,
		})
	}
	if len(entries) == 0 {
		return 0, fmt.Errorf("文件中未解析出 KEV 记录")
	}
	marked, err := s.repo.MarkKEV(entries)
	if err != nil {
		return 0, err
	}
	s.audit.Log(userID, "导入", "NVD 漏洞库",
		fmt.Sprintf("KEV 在野利用导入 %d 条（文件 %s）", marked, path), "成功", ip)
	return marked, nil
}

// cnvdVuln CNVD/CNNVD 导入行（JSON 或 CSV，字段口径与 Python import_cnvd_file 一致）。
type cnvdVuln struct {
	ID          string
	Description string
	Published   string
	Cpes        []string
}

// parseCNVDFile 解析 CNVD/CNNVD 文件：
//	JSON：{"vulns": [{"id","description","published","cvss","cpes":[...]}]}（vulns 可为顶层数组）
//	CSV ：表头 id,description,published,cpes（cpes 用 | 分隔，UTF-8 BOM 兼容）
func parseCNVDFile(path string) ([]cnvdVuln, error) {
	// AUD-P2：与 JSON 分支一致的输入限额（100MB）。
	if err := errIfFileTooLarge(path, MaxVulnImportBytes, "CNVD CSV"); err != nil {
		return nil, err
	}
	if strings.EqualFold(filepath.Ext(path), ".csv") {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		rd := csv.NewReader(f)
		records, err := rd.ReadAll()
		if err != nil {
			return nil, fmt.Errorf("CSV 解析失败: %w", err)
		}
		var rows []cnvdVuln
		for i, rec := range records {
			if len(rec) == 0 {
				continue
			}
			if i == 0 { // 表头
				if strings.EqualFold(strings.TrimPrefix(rec[0], "\ufeff"), "id") {
					continue
				}
			}
			get := func(idx int) string {
				if idx < len(rec) {
					return strings.TrimSpace(rec[idx])
				}
				return ""
			}
			id := get(0)
			if id == "" {
				continue
			}
			var cpes []string
			for _, c := range strings.Split(get(3), "|") {
				if c = strings.TrimSpace(c); c != "" {
					cpes = append(cpes, c)
				}
			}
			rows = append(rows, cnvdVuln{ID: id, Description: get(1), Published: get(2), Cpes: cpes})
		}
		return rows, nil
	}
	if err := errIfFileTooLarge(path, MaxVulnImportBytes, "CNVD CSV"); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var data any
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	var vulns []any
	switch v := data.(type) {
	case map[string]any:
		vulns, _ = v["vulns"].([]any)
	case []any:
		vulns = v
	default:
		return nil, fmt.Errorf("无法识别的 CNVD 导入格式")
	}
	rows := make([]cnvdVuln, 0, len(vulns))
	for _, item := range vulns {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		id, _ := m["id"].(string)
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		desc, _ := m["description"].(string)
		pub, _ := m["published"].(string)
		var cpes []string
		if list, ok := m["cpes"].([]any); ok {
			for _, c := range list {
				if cs, ok := c.(string); ok && strings.TrimSpace(cs) != "" {
					cpes = append(cpes, strings.TrimSpace(cs))
				}
			}
		}
		rows = append(rows, cnvdVuln{ID: id, Description: desc, Published: pub, Cpes: cpes})
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("文件中未解析出漏洞记录")
	}
	return rows, nil
}

// ImportCNVDFile 导入 CNVD/CNNVD 兼容文件（JSON/CSV）。
func (s *NVDService) ImportCNVDFile(userID int64, path, ip string) (int, error) {
	rows, err := parseCNVDFile(path)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		if err := s.repo.InsertCVECompatRow(r.ID, r.Description, r.Published, r.Cpes); err != nil {
			return n, err
		}
		n++
	}
	s.audit.Log(userID, "导入", "NVD 漏洞库",
		fmt.Sprintf("CNVD/CNNVD 兼容导入 %d 条（文件 %s）", n, path), "成功", ip)
	return n, nil
}

// ListByKeyword 关键字检索漏洞库（CNVD 无标准 CPE 时的检索口径）。
func (s *NVDService) ListByKeyword(keyword string, limit int) ([]repositories.NVDKeywordHit, error) {
	return s.repo.ListByKeyword(keyword, limit)
}

// CountKEV 已标注在野利用条数。
func (s *NVDService) CountKEV() (int, error) { return s.repo.CountKEV() }

// ---------------------------------------------------------------------------
// NVD 在线同步（D-Online；与 Python nvd_sync.py 行为对齐——孤立需网络功能，
// 与单机离线主流程解耦：调用方 UI 明示需要网络，同步失败不影响离线导入）。
// ---------------------------------------------------------------------------

// NVDSyncProduct 在线同步目标（按组件 CPE 定向拉取，virtualMatchString）。
type NVDSyncProduct struct {
	Product string `json:"product"` // 组件名（cpe product 段）
	Version string `json:"version,omitempty"`
}

// NVDSyncStatus 单组件同步结果。
type NVDSyncStatus struct {
	Product string `json:"product"`
	Count   int    `json:"count"`
	Error   string `json:"error,omitempty"`
}

// NVDSyncReport 同步汇总。
type NVDSyncReport struct {
	Products   []NVDSyncStatus `json:"products"`
	Total      int             `json:"total"`
	DurationMS int64           `json:"duration_ms"`
	Warning    string          `json:"warning"`
}

// nvdAPI2Response NVD CVE API 2.0 响应（子集）。
type nvdAPI2Response struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Configurations []struct {
				Nodes []struct {
					CPEMatch []struct {
						Criteria              string  `json:"criteria"`
						VersionStartIncluding *string `json:"versionStartIncluding"`
						VersionEndIncluding   *string `json:"versionEndIncluding"`
						VersionStartExcluding *string `json:"versionStartExcluding"`
						VersionEndExcluding   *string `json:"versionEndExcluding"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// nvdSyncer 可注入 HTTP 端点（测试 mock）。
var nvdAPIBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// SyncOnline 在线同步 NVD（按组件 virtualMatchString 定向；无 API Key 限速 6.5s/请求）。
func (s *NVDService) SyncOnline(userID int64, products []NVDSyncProduct, ip string) (*NVDSyncReport, error) {
	if len(products) == 0 {
		return nil, fmt.Errorf("未指定同步组件（products 为空）")
	}
	report := &NVDSyncReport{Products: []NVDSyncStatus{},
		Warning: "在线同步需要网络；无 API Key 时按 NVD 官方限速 6.5s/请求，结果与离线导入同库"}
	start := time.Now()
	client := &http.Client{Timeout: 30 * time.Second}
	for i, prod := range products {
		name := strings.TrimSpace(prod.Product)
		if name == "" {
			continue
		}
		if i > 0 {
			time.Sleep(6500 * time.Millisecond) // NVD 无 Key 限速（对齐 Python 6.5s）
		}
		status := NVDSyncStatus{Product: name}
		vms := fmt.Sprintf("cpe:2.3:a:*:%s:*", url.PathEscape(strings.ToLower(name)))
		q := nvdAPIBaseURL + "?virtualMatchString=" + url.QueryEscape(vms) + "&resultsPerPage=2000"
		resp, err := client.Get(q)
		if err != nil {
			status.Error = fmt.Sprintf("请求失败：%v（检查网络可达性）", err)
			report.Products = append(report.Products, status)
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if rerr != nil || resp.StatusCode != 200 {
			status.Error = fmt.Sprintf("NVD 响应异常：HTTP %d", resp.StatusCode)
			report.Products = append(report.Products, status)
			continue
		}
		var parsed nvdAPI2Response
		if jerr := json.Unmarshal(body, &parsed); jerr != nil {
			status.Error = fmt.Sprintf("响应解析失败：%v", jerr)
			report.Products = append(report.Products, status)
			continue
		}
		for _, vuln := range parsed.Vulnerabilities {
			cve := vuln.CVE
			if cve.ID == "" {
				continue
			}
			desc := ""
			for _, d := range cve.Descriptions {
				if d.Lang == "en" && d.Value != "" {
					desc = d.Value
					break
				}
			}
			matches := make([]map[string]any, 0, 4)
			for _, cfg := range cve.Configurations {
				for _, node := range cfg.Nodes {
					for _, m := range node.CPEMatch {
						entry := map[string]any{"cpe23Uri": m.Criteria}
						if m.VersionStartIncluding != nil {
							entry["versionStartIncluding"] = *m.VersionStartIncluding
						}
						if m.VersionEndIncluding != nil {
							entry["versionEndIncluding"] = *m.VersionEndIncluding
						}
						if m.VersionStartExcluding != nil {
							entry["versionStartExcluding"] = *m.VersionStartExcluding
						}
						if m.VersionEndExcluding != nil {
							entry["versionEndExcluding"] = *m.VersionEndExcluding
						}
						matches = append(matches, entry)
					}
				}
			}
			cpeJSON, _ := json.Marshal(matches)
			if err := s.repo.UpsertCVE(cve.ID, desc, cve.Published, string(cpeJSON)); err == nil {
				status.Count++
			}
		}
		report.Total += status.Count
		report.Products = append(report.Products, status)
	}
	report.DurationMS = time.Since(start).Milliseconds()
	s.audit.Log(userID, "同步", "NVD 漏洞库",
		fmt.Sprintf("在线同步 %d 组件共 %d 条 CVE（需网络，限速 6.5s/请求）",
			len(products), report.Total),
		map[bool]string{true: "成功", false: "部分失败"}[report.Total > 0 || len(products) == 0], ip)
	return report, nil
}

// ---------------------------------------------------------------------------
// WP3 AC-010：NVD 结果转技术核查 finding 与风险草稿（复核态）
// ---------------------------------------------------------------------------

// NVDToDrafts 把 KEV 标记 CVE 转为风险草稿（risks 表，risk_source 含 CVE 编号；
// 落库即草稿，须人工复核——INV-2）。返回新增条数。
func (s *NVDService) NVDToDrafts(userID, projectID int64, ip string) (int, error) {
	if s.riskRepo == nil {
		return 0, fmt.Errorf("riskRepo 未注入")
	}
	// AUD-P2-09：改用 KEV 专用查询（kev=1 且带 CPE 配置，新→旧），
	// 消除全量字典序取前 5000 的时代截断。
	rows, err := s.repo.ListKEV(5000)
	if err != nil {
		return 0, err
	}
	inserted := 0
	for _, r := range rows {
		if !r.KEV {
			continue
		}
		desc := fmt.Sprintf("KEV 在野利用漏洞 %s：%s", r.CVEID, truncateNVD(r.Description, 120))
		exists, derr := s.riskRepo.ExistsRiskByDescription(projectID, desc)
		if derr != nil {
			return inserted, derr
		}
		if exists {
			continue
		}
		if _, err := s.riskRepo.CreateDraftRisk(projectID, "数据安全技术", "漏洞与补丁",
			desc, "NVD/KEV:"+r.CVEID, userID); err != nil {
			return inserted, err
		}
		inserted++
	}
	s.audit.Log(userID, "生成", "漏洞库",
		fmt.Sprintf("项目 %d 从 NVD/KEV 生成风险草稿 %d 条", projectID, inserted), "成功", ip)
	return inserted, nil
}

func truncateNVD(s string, n int) string {
	runes := []rune(s)
	if len(runes) > n {
		return string(runes[:n]) + "…"
	}
	return s
}
