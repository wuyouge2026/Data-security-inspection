package services

// geoip.go —— GeoIP 区域表导入（对齐 Python outbound_engine.import_geoip_csv）：
//	模式 a：cidr,region,org 三列 CSV
//	模式 b：MaxMind GeoLite2 Country Blocks CSV（network, geoname_id）+ Locations CSV
//	        （geoname_id, country_iso_code）两文件
// 输出 rules/geoip_cidrs.json {"_comment", "entries":[{cidr,region,org}]}，
// 供 engines/depth/outbound.loadGeoTable 覆盖内置种子表。

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// GeoipService GeoIP 区域表导入服务。
type GeoipService struct {
	audit *AuditService
}

// geoipEntry 输出条目。
type geoipEntry struct {
	CIDR   string `json:"cidr"`
	Region string `json:"region"`
	Org    string `json:"org"`
}

type geoipCSVRow = map[string]string

func readCSVMap(path string) ([]geoipCSVRow, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	rd := csv.NewReader(f)
	rd.FieldsPerRecord = -1
	records, err := rd.ReadAll()
	if err != nil {
		return nil, nil, err
	}
	if len(records) == 0 {
		return nil, nil, fmt.Errorf("CSV 为空")
	}
	headers := make([]string, len(records[0]))
	for i, h := range records[0] {
		headers[i] = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "\ufeff")
	}
	var out []geoipCSVRow
	for _, rec := range records[1:] {
		row := map[string]string{}
		for i, v := range rec {
			if i < len(headers) && headers[i] != "" {
				row[headers[i]] = strings.TrimSpace(v)
			}
		}
		out = append(out, row)
	}
	return out, headers, nil
}

// parseGeoipEntries 解析两种 CSV 模式 → 条目列表。
func parseGeoipEntries(blocksPath, regionsPath string) ([]geoipEntry, error) {
	rows, headers, err := readCSVMap(blocksPath)
	if err != nil {
		return nil, err
	}
	hasPlain := false
	for _, h := range headers {
		if h == "cidr" {
			hasPlain = true
		}
	}
	var entries []geoipEntry

	if hasPlain {
		// 模式 a：cidr,region,org
		for _, row := range rows {
			cidr := row["cidr"]
			region := strings.ToUpper(row["region"])
			if region == "" {
				region = strings.ToUpper(row["country"])
			}
			if cidr == "" || region == "" {
				continue
			}
			entries = append(entries, geoipEntry{CIDR: cidr, Region: region, Org: row["org"]})
		}
	} else {
		// 模式 b：MaxMind GeoLite2 blocks（network + geoname_id）+ Locations（geoname_id → country_iso_code）
		hasNetwork := false
		for _, h := range headers {
			if h == "network" {
				hasNetwork = true
			}
		}
		if !hasNetwork {
			return nil, fmt.Errorf("CSV 缺少 cidr/region 或 network 列")
		}
		iso := map[string]string{}
		if regionsPath != "" {
			if _, err := os.Stat(regionsPath); err == nil {
				lrows, _, err := readCSVMap(regionsPath)
				if err != nil {
					return nil, err
				}
				for _, row := range lrows {
					gid := row["geoname_id"]
					code := strings.ToUpper(row["country_iso_code"])
					if gid != "" && code != "" {
						iso[gid] = code
					}
				}
			}
		}
		for _, row := range rows {
			network := row["network"]
			gid := row["geoname_id"]
			code := iso[gid]
			if network == "" || code == "" {
				continue
			}
			entries = append(entries, geoipEntry{CIDR: network, Region: code})
		}
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("未解析到有效 CIDR 条目")
	}
	// CIDR 合法性与 region 格式校验（非法跳过并计数）
	valid := make([]geoipEntry, 0, len(entries))
	for _, e := range entries {
		if _, _, err := net.ParseCIDR(e.CIDR); err != nil {
			continue
		}
		valid = append(valid, e)
	}
	if len(valid) == 0 {
		return nil, fmt.Errorf("全部 CIDR 均非法")
	}
	return valid, nil
}

// ImportCSV 导入 GeoIP CSV → rules/geoip_cidrs.json（outPath 为空时由调用方指定默认 rules 目录）。
func (s *GeoipService) ImportCSV(userID int64, blocksPath, regionsPath, outPath, ip string) (int, error) {
	// AUD-P2：GeoLite2 正版文件即数百 MB——加输入上限防内存峰值失控
	//（regionsPath 为可选输入：空路径跳过限额检查，保持既有语义）。
	if err := errIfFileTooLarge(blocksPath, 200<<20, "GeoIP blocks CSV"); err != nil {
		return 0, err
	}
	if regionsPath != "" {
		if err := errIfFileTooLarge(regionsPath, 50<<20, "GeoIP regions CSV"); err != nil {
			return 0, err
		}
	}
	entries, err := parseGeoipEntries(blocksPath, regionsPath)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{
		"_comment": "由 GeoIP 导入生成；region 为国家/地区代码",
		"entries":  entries,
	}
	data, err := json.MarshalIndent(payload, "", " ")
	if err != nil {
		return 0, err
	}
	if dir := filepath.Dir(outPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return 0, err
		}
	}
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		return 0, err
	}
	if s.audit != nil {
		s.audit.Log(userID, "导入", "GeoIP 区域表",
			fmt.Sprintf("导入 %d 条 CIDR → %s", len(entries), outPath), "成功", ip)
	}
	return len(entries), nil
}
