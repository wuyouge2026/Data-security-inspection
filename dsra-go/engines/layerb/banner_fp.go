package layerb

// banner_fp.go —— WP3 AC-009：HTTP 服务横幅指纹库与命中识别。
// 规则外置 rules/fingerprints/http_banner.json（version 化，与层次 A 规则同口径）。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// BannerFingerprint HTTP 横幅指纹条目。
type BannerFingerprint struct {
	ID       string `json:"id"`
	Product  string `json:"product"`
	Target   string `json:"target"`   // server | body
	Match    string `json:"match"`
	ItemCode string `json:"item_code"`
}

// BannerMatch 指纹命中。
type BannerMatch struct {
	FingerprintID string `json:"fingerprint_id"`
	Product       string `json:"product"`
	ItemCode      string `json:"item_code"`
	Observed      string `json:"observed,omitempty"`
}

// MatchBannerFingerprint 指纹匹配（observed: {"server","body_head"}；返回首条命中）。
func MatchBannerFingerprint(observed map[string]string, rulesDir string) (*BannerMatch, error) {
	fps, err := loadBannerFingerprints(rulesDir)
	if err != nil {
		return nil, err
	}
	for _, fp := range fps {
		switch fp.Target {
		case "server":
			if strings.Contains(observed["server"], "") || observed["server"] != "" {
				if rx, err := regexp.Compile("(?i)" + fp.Match); err == nil &&
					rx.MatchString(observed["server"]) {
					return &BannerMatch{FingerprintID: fp.ID, Product: fp.Product,
						ItemCode: fp.ItemCode, Observed: observed["server"]}, nil
				}
			}
		case "body":
			if rx, err := regexp.Compile("(?i)" + fp.Match); err == nil &&
				rx.MatchString(observed["body_head"]) {
				return &BannerMatch{FingerprintID: fp.ID, Product: fp.Product,
					ItemCode: fp.ItemCode, Observed: observed["body_head"]}, nil
			}
		}
	}
	return nil, nil
}

// ListBannerFingerprints 指纹清单（前端展示）。
func ListBannerFingerprints(rulesDir string) ([]BannerFingerprint, error) {
	fps, err := loadBannerFingerprints(rulesDir)
	if err != nil {
		return nil, err
	}
	sort.Slice(fps, func(i, j int) bool { return fps[i].ID < fps[j].ID })
	return fps, nil
}

func loadBannerFingerprints(rulesDir string) ([]BannerFingerprint, error) {
	if rulesDir == "" {
		rulesDir = "rules"
	}
	raw, err := os.ReadFile(filepath.Join(rulesDir, "fingerprints", "http_banner.json"))
	if err != nil {
		return nil, fmt.Errorf("指纹库不可读: %w", err)
	}
	var box struct {
		Version     string              `json:"version"`
		Fingerprints []BannerFingerprint `json:"fingerprints"`
	}
	if err := json.Unmarshal(raw, &box); err != nil {
		return nil, fmt.Errorf("指纹库解析失败: %w", err)
	}
	return box.Fingerprints, nil
}
