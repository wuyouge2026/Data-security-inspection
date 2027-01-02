package services

// bundle.go —— 交付包生成服务（N4 对齐）：
// out/{results/<文件>, manifest.json, bundle.zip}，manifest 含各文件 SHA-256 与统计，
// bundle.zip 可选口令保护（ZipCrypto，与 Python utils_zipcrypto 互读）。
//
// 与 Python tool_orchestrator 交付结构对齐：
//	results/<tool>.json / .csv   取证结果文件（由调用方给出）
//	manifest.json                文件清单 + SHA-256 + 运行统计
//	bundle.zip                   results 打包（口令为空时不加密）

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dsra-go/crypto"
)

// BundleService 交付包服务。
type BundleService struct {
	audit *AuditService
}

// SetBundleAudit 注入审计服务。
func (s *BundleService) SetAudit(a *AuditService) { s.audit = a }

// BundleSource 交付源文件（Path 本地路径；Arc 包内归档名，空 = 文件名）。
type BundleSource struct {
	Path string `json:"path"`
	Arc  string `json:"arc,omitempty"`
}

// bundleManifest 交付包清单。
type bundleManifest struct {
	Format    string          `json:"format"`
	Version   string          `json:"version"`
	CreatedAt string          `json:"created_at"`
	Meta      map[string]any  `json:"meta,omitempty"`
	Files     []bundleFile    `json:"files"`
	TotalSize int64           `json:"total_size"`
	Encrypted bool            `json:"encrypted"`
}

// bundleFile 清单单文件条目。
type bundleFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// BundleReport 交付包生成结果。
type BundleReport struct {
	OutDir       string   `json:"out_dir"`
	ManifestPath string   `json:"manifest_path"`
	BundleZip    string   `json:"bundle_zip,omitempty"`
	Files        []string `json:"files"`
	Encrypted    bool     `json:"encrypted"`
}

// ExportBundle 生成交付包。
//
//	password 为空时 bundle.zip 不加密（仍生成 plain zip）。
func (s *BundleService) ExportBundle(userID, projectID int64, sources []BundleSource,
	outDir, password, ip string) (*BundleReport, error) {

	if len(sources) == 0 {
		return nil, fmt.Errorf("没有可打包的交付文件")
	}
	resultsDir := filepath.Join(outDir, "results")
	if err := os.MkdirAll(resultsDir, 0o755); err != nil {
		return nil, err
	}

	manifest := bundleManifest{
		Format:    "dsra-bundle",
		Version:   "1.0",
		CreatedAt: time.Now().Format("2006-01-02 15:04:05"),
		Meta: map[string]any{
			"project_id": projectID,
			"producer":   "DSRA-Go",
			"version":    ServiceVersion,
		},
		Files:     []bundleFile{},
		Encrypted: password != "",
	}
	var files []crypto.ZipEntry
	report := &BundleReport{OutDir: outDir, Files: []string{}, Encrypted: password != ""}

	// AUD-P3：交付源文件总量配额（防误选大目录导致整包入内存 OOM）。
	const maxBundleTotal = 2 << 30 // 2GB
	var bundleTotal int64
	for _, src := range sources {
		if st, serr := os.Stat(src.Path); serr == nil {
			bundleTotal += st.Size()
		}
	}
	if bundleTotal > maxBundleTotal {
		return nil, fmt.Errorf("交付文件总量 %d MB 超过上限 %d MB，请分批导出", bundleTotal>>20, maxBundleTotal>>20)
	}

	for _, src := range sources {
		data, err := os.ReadFile(src.Path)
		if err != nil {
			return nil, fmt.Errorf("读取 %s: %w", src.Path, err)
		}
		arc := src.Arc
		if arc == "" {
			arc = filepath.Base(src.Path)
		}
		// 复制到 results/
		dst := filepath.Join(resultsDir, filepath.Base(arc))
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return nil, err
		}
		sum := sha256HexFile(data)
		manifest.Files = append(manifest.Files, bundleFile{
			Path: "results/" + filepath.Base(arc), Size: int64(len(data)), SHA256: sum,
		})
		manifest.TotalSize += int64(len(data))
		report.Files = append(report.Files, dst)
		files = append(files, crypto.ZipEntry{Src: dst, Arc: filepath.Base(arc)})
	}

	// manifest.json（包外，不入 bundle.zip —— 与 Python 结构一致）
	manifestPath := filepath.Join(outDir, "manifest.json")
	mJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(manifestPath, mJSON, 0o644); err != nil {
		return nil, err
	}
	report.ManifestPath = manifestPath

	// bundle.zip
	zipPath := filepath.Join(outDir, "bundle.zip")
	if password != "" {
		if err := crypto.CreateEncryptedZip(files, zipPath, password, ""); err != nil {
			return nil, err
		}
	} else {
		if err := createPlainZip(files, zipPath); err != nil {
			return nil, err
		}
	}
	report.BundleZip = zipPath

	if s.audit != nil {
		s.audit.Log(userID, "交付包导出", "工具核查",
			fmt.Sprintf("项目 %d 生成交付包：%d 文件（%s 加密），manifest SHA-256 齐备",
				projectID, len(files), map[bool]string{true: "ZipCrypto 口令", false: "明文"}[password != ""]),
			"成功", ip)
	}
	return report, nil
}

// createPlainZip 生成未加密 zip。
func createPlainZip(entries []crypto.ZipEntry, zipPath string) error {
	zf, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	defer zf.Close()
	zw := zip.NewWriter(zf)
	for _, e := range entries {
		data, err := os.ReadFile(e.Src)
		if err != nil {
			return err
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.Arc, Method: zip.Deflate})
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	return zw.Close()
}

func sha256HexFile(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
