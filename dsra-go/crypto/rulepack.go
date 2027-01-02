package crypto

// rulepack.go —— 规则包签名与安装（对齐 Python rule_package.py E 能力全生命周期）。
//
// 格式（zip）：
//	manifest.json   规范 JSON：{format, version, name, package_version, created_at, files:{名: sha256}}
//	manifest.sig    RSA PKCS#1 v1.5 / SHA-256 签名（base64 文本）
//	public.pem      可选：签名公钥（未提供时使用信任锚 rules/rulepack_public.pem）
//	<数据文件>      rules 目录允许的白名单文件
//
// 安全约束（继承 Python 口径）：
//	- 只允许写入白名单文件名（ALLOWED_FILES），拒绝路径穿越/绝对路径/子目录
//	- 逐文件 SHA-256 校验，签名覆盖 manifest 原文（canonical JSON）
//	- 安装前备份被覆盖文件到 .rulepack_backup/<时间戳>/，支持一键回滚
//	- 安装状态记录 .rulepack_state.json（active + history 上限 20）

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// RulePackageFormat / RulePackageVersion 格式标识（与 Python 一致）。
const (
	RulePackageFormat  = "dsra-rulepkg"
	RulePackageVersion = "1.0"
	// RuleTrustAnchor 信任锚文件名（rules 目录内）。
	RuleTrustAnchor = "rulepack_public.pem"
	// RuleStateFile / RuleBackupDir 安装状态与备份目录名。
	RuleStateFile = ".rulepack_state.json"
	RuleBackupDir = ".rulepack_backup"
)

// AllowedRuleFiles 规则包白名单文件名（与 Python ALLOWED_FILES 一致）。
var AllowedRuleFiles = map[string]bool{
	"sensitive_patterns.json": true, "weak_passwords.txt": true,
	"threat_windows.json": true, "geoip_cidrs.json": true,
	"log_field_maps.json": true, "probe_paths.json": true,
	"account_privilege_mysql.json": true, "account_sql_dump.json": true,
	"account_windows.json": true, "baseline_config_mysql.json": true,
	"baseline_config_windows.json": true, "log_sample.json": true,
	"tls_config.json": true,
}

// RulePackageError 规则包操作错误（对齐 Python RulePackageError）。
type RulePackageError struct{ Msg string }

func (e *RulePackageError) Error() string { return e.Msg }

func ruleErr(format string, args ...any) error {
	return &RulePackageError{Msg: fmt.Sprintf(format, args...)}
}

// ---------------------------------------------------------------------------
// 密钥
// ---------------------------------------------------------------------------

// GenerateRuleKeypair 生成 RSA 密钥对（PKCS#1 PEM，与 PyCryptodome RSA.export_key 兼容）。
func GenerateRuleKeypair(privatePath, publicPath string, bits int) (map[string]string, error) {
	if bits <= 0 {
		bits = 2048
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey),
	})
	if dir := filepath.Dir(privatePath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if dir := filepath.Dir(publicPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(privatePath, privPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(publicPath, pubPEM, 0o644); err != nil {
		return nil, err
	}
	absPriv, _ := filepath.Abs(privatePath)
	absPub, _ := filepath.Abs(publicPath)
	return map[string]string{"private": absPriv, "public": absPub}, nil
}

// loadRuleKey 读取 PEM 公钥或私钥。
func loadRuleKey(path string) (*rsa.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, ruleErr("PEM 解析失败：%s", path)
	}
	switch block.Type {
	case "RSA PUBLIC KEY", "PUBLIC KEY":
		if k, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
			return k, nil
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		r, ok := k.(*rsa.PublicKey)
		if !ok {
			return nil, ruleErr("非 RSA 公钥：%s", path)
		}
		return r, nil
	case "RSA PRIVATE KEY", "PRIVATE KEY":
		var priv *rsa.PrivateKey
		if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			priv = k
		} else if k2, err2 := x509.ParsePKCS8PrivateKey(block.Bytes); err2 == nil {
			r, ok := k2.(*rsa.PrivateKey)
			if !ok {
				return nil, ruleErr("非 RSA 私钥：%s", path)
			}
			priv = r
		} else {
			return nil, err
		}
		return &priv.PublicKey, nil
	default:
		return nil, ruleErr("未知 PEM 类型 %q：%s", block.Type, path)
	}
}

// ---------------------------------------------------------------------------
// 打包 / 签名
// ---------------------------------------------------------------------------

// ruleManifest 规则包清单。
type ruleManifest struct {
	Format         string            `json:"format"`
	Version        string            `json:"version"`
	Name           string            `json:"name"`
	PackageVersion string            `json:"package_version"`
	CreatedAt      string            `json:"created_at"`
	Files          map[string]string `json:"files"`
}

// canonicalJSON 规范 JSON（sort_keys + 紧凑分隔符，与 Python _canonical 一致）。
func canonicalJSON(v any) ([]byte, error) {
	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false) // ensure_ascii=False 口径
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// BuildRulePackage 对 rules 文件签名打包（files 为绝对/相对路径，落包用 basename）。
// publicKeyPath 为包内附带的公钥文件（includePublic=true 时写入 public.pem；
// 空串则从私钥同目录 <stem>_public.pem 推导，不存在时不附带）。
func BuildRulePackage(name, version string, files []string, outZip,
	privateKeyPath, publicKeyPath string, includePublic bool, createdAt string) (string, error) {
	if len(files) == 0 {
		return "", ruleErr("没有可打包的规则文件")
	}
	manifestFiles := map[string]string{}
	type resolved struct{ src, base string }
	var rs []resolved
	for _, src := range files {
		base := filepath.Base(src)
		if !allowedRulePath(base) {
			return "", ruleErr("不允许的规则文件名：%s", base)
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return "", fmt.Errorf("读取 %s: %w", src, err)
		}
		sum := sha256.Sum256(data)
		manifestFiles[base] = fmt.Sprintf("%x", sum)
		rs = append(rs, resolved{src: src, base: base})
	}
	if createdAt == "" {
		createdAt = time.Now().Format("2006-01-02 15:04:05")
	}
	manifest := ruleManifest{
		Format: RulePackageFormat, Version: RulePackageVersion,
		Name: name, PackageVersion: version, CreatedAt: createdAt,
		Files: manifestFiles,
	}
	manifestBytes, err := canonicalJSON(manifest)
	if err != nil {
		return "", err
	}

	privRaw, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return "", fmt.Errorf("读取私钥 %s: %w", privateKeyPath, err)
	}
	block, _ := pem.Decode(privRaw)
	if block == nil {
		return "", ruleErr("私钥 PEM 解析失败：%s", privateKeyPath)
	}
	var priv *rsa.PrivateKey
	if k, e := x509.ParsePKCS1PrivateKey(block.Bytes); e == nil {
		priv = k
	} else if k2, e2 := x509.ParsePKCS8PrivateKey(block.Bytes); e2 == nil {
		r, ok := k2.(*rsa.PrivateKey)
		if !ok {
			return "", ruleErr("非 RSA 私钥：%s", privateKeyPath)
		}
		priv = r
	} else {
		return "", e
	}
	digest := sha256.Sum256(manifestBytes)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}

	if dir := filepath.Dir(outZip); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
	}
	zf, err := os.Create(outZip)
	if err != nil {
		return "", err
	}
	defer zf.Close()
	zw := zip.NewWriter(zf)
	writeFile := func(name string, data []byte) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	if err := writeFile("manifest.json", manifestBytes); err != nil {
		return "", err
	}
	if err := writeFile("manifest.sig", []byte(base64.StdEncoding.EncodeToString(sig))); err != nil {
		return "", err
	}
	if includePublic {
		pubPath := publicKeyPath
		if pubPath == "" {
			pubPath = strings.TrimSuffix(privateKeyPath, filepath.Ext(privateKeyPath)) + "_public.pem"
		}
		if pubPEM, e := os.ReadFile(pubPath); e == nil {
			_ = writeFile("public.pem", pubPEM)
		}
	}
	for _, r := range rs {
		data, err := os.ReadFile(r.src)
		if err != nil {
			return "", err
		}
		if err := writeFile(r.base, data); err != nil {
			return "", err
		}
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	abs, _ := filepath.Abs(outZip)
	return abs, nil
}

// ---------------------------------------------------------------------------
// 校验
// ---------------------------------------------------------------------------

// RuleVerifyResult 校验结果（对齐 Python verify_package 返回结构）。
type RuleVerifyResult struct {
	OK        bool             `json:"ok"`
	Manifest  ruleManifest     `json:"manifest"`
	Errors    []string         `json:"errors"`
	PublicKey string           `json:"public_key"`
}

// safeZipMembers 防路径穿越检查（对齐 Python _safe_members）。
func safeZipMembers(zr *zip.Reader) ([]string, error) {
	names := make([]string, 0, len(zr.File))
	for _, f := range zr.File {
		n := f.Name
		if strings.HasPrefix(n, "/") || strings.Contains(n, "\\") ||
			strings.Contains(n, "..") {
			return nil, ruleErr("非法包内路径：%s", n)
		}
		names = append(names, n)
	}
	return names, nil
}

// VerifyRulePackage 验签 + 逐文件哈希校验。
//
// 公钥优先级：显式指定 > 包内 public.pem > 信任锚（trustAnchorPath）。
func VerifyRulePackage(zipPath, explicitKeyPath, trustAnchorPath string) RuleVerifyResult {
	result := RuleVerifyResult{OK: false, Errors: []string{}}
	fail := func(msg string) RuleVerifyResult {
		result.Errors = append(result.Errors, msg)
		return result
	}
	raw, err := os.ReadFile(zipPath)
	if err != nil {
		return fail(fmt.Sprintf("读取失败: %v", err))
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return fail(fmt.Sprintf("ZIP 解析失败: %v", err))
	}
	names, err := safeZipMembers(zr)
	if err != nil {
		return fail(err.Error())
	}
	nameSet := map[string]bool{}
	for _, n := range names {
		nameSet[n] = true
	}
	if !nameSet["manifest.json"] || !nameSet["manifest.sig"] {
		return fail("缺少 manifest.json / manifest.sig")
	}
	readZip := func(name string) ([]byte, error) {
		for _, f := range zr.File {
			if f.Name == name {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(rc)
			}
		}
		return nil, os.ErrNotExist
	}
	manifestBytes, err := readZip("manifest.json")
	if err != nil {
		return fail("读取 manifest.json 失败")
	}
	var manifest ruleManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return fail(fmt.Sprintf("manifest 解析失败: %v", err))
	}
	if manifest.Format != RulePackageFormat {
		return fail("规则包格式标识不匹配")
	}
	sigB64, err := readZip("manifest.sig")
	if err != nil {
		return fail("读取 manifest.sig 失败")
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigB64)))
	if err != nil {
		return fail("签名 base64 解析失败")
	}

	var pubBytes []byte
	if explicitKeyPath != "" && fileExists(explicitKeyPath) {
		pubBytes, err = os.ReadFile(explicitKeyPath)
		if err != nil {
			return fail(fmt.Sprintf("读取公钥失败: %v", err))
		}
		result.PublicKey = explicitKeyPath
	} else if nameSet["public.pem"] {
		// AUD-P1-07：包内自带公钥不得架空信任锚——必须与锚一致，否则拒绝。
		pubBytes, _ = readZip("public.pem")
		if trustAnchorPath != "" && fileExists(trustAnchorPath) {
			anchor, rerr := os.ReadFile(trustAnchorPath)
			if rerr != nil {
				return fail(fmt.Sprintf("读取信任锚失败: %v", rerr))
			}
			if !bytes.Equal(bytes.TrimSpace(pubBytes), bytes.TrimSpace(anchor)) {
				return fail("包内公钥与信任锚不一致：拒绝验证（疑似规则包投毒）")
			}
			result.PublicKey = "信任锚（与包内公钥一致）"
		} else {
			return fail("包内自带公钥且无信任锚可比对：拒绝验证")
		}
	} else if trustAnchorPath != "" && fileExists(trustAnchorPath) {
		pubBytes, err = os.ReadFile(trustAnchorPath)
		if err != nil {
			return fail(fmt.Sprintf("读取信任锚失败: %v", err))
		}
		result.PublicKey = trustAnchorPath
	} else {
		return fail("缺少公钥（包内/指定/信任锚均无）")
	}
	pub, err := loadRuleKeyFromBytes(pubBytes)
	if err != nil {
		return fail(err.Error())
	}
	digest := sha256.Sum256(manifestBytes)
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], signature); err != nil {
		return fail("签名校验失败（包被篡改或公钥不匹配）")
	}

	sortedNames := make([]string, 0, len(manifest.Files))
	for base := range manifest.Files {
		sortedNames = append(sortedNames, base)
	}
	sort.Strings(sortedNames)
	for _, base := range sortedNames {
		digest := manifest.Files[base]
		if !allowedRulePath(base) {
			result.Errors = append(result.Errors, fmt.Sprintf("包内包含未授权文件：%s", base))
			continue
		}
		data, err := readZip(base)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("缺少文件：%s", base))
			continue
		}
		sum := sha256.Sum256(data)
		if fmt.Sprintf("%x", sum) != digest {
			result.Errors = append(result.Errors, fmt.Sprintf("文件哈希不匹配：%s", base))
		}
	}
	result.Manifest = manifest
	result.OK = len(result.Errors) == 0
	return result
}

func loadRuleKeyFromBytes(raw []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, ruleErr("公钥 PEM 解析失败")
	}
	switch block.Type {
	case "RSA PUBLIC KEY":
		return x509.ParsePKCS1PublicKey(block.Bytes)
	case "PUBLIC KEY":
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		r, ok := k.(*rsa.PublicKey)
		if !ok {
			return nil, ruleErr("非 RSA 公钥")
		}
		return r, nil
	default:
		return nil, ruleErr("未知公钥 PEM 类型 %q", block.Type)
	}
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// ---------------------------------------------------------------------------
// 安装 / 回滚 / 状态
// ---------------------------------------------------------------------------

// ruleState 安装状态文件结构。
type ruleState struct {
	Active       *ruleActiveInstall `json:"active"`
	History      []ruleActiveInstall `json:"history"`
	LastRollback map[string]any     `json:"last_rollback,omitempty"`
}

type ruleActiveInstall struct {
	Name         string          `json:"name"`
	Version      string          `json:"version"`
	FormatVersion string         `json:"format_version"`
	InstalledAt  string          `json:"installed_at"`
	Activated    bool            `json:"activated"`
	Files        []string        `json:"files"`
	Existed      map[string]bool `json:"existed"`
	BackupDir    string          `json:"backup_dir"`
}

func readRuleState(rulesDir string) ruleState {
	var st ruleState
	raw, err := os.ReadFile(filepath.Join(rulesDir, RuleStateFile))
	if err != nil || json.Unmarshal(raw, &st) != nil {
		return ruleState{}
	}
	return st
}

func writeRuleState(rulesDir string, st ruleState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(rulesDir, RuleStateFile), data, 0o644)
}

// InstallRulePackage 验签通过后安装到 rules 目录（备份被覆盖文件，记录状态）。
func InstallRulePackage(zipPath, rulesDir, explicitKeyPath string) (map[string]any, error) {
	report := VerifyRulePackage(zipPath, explicitKeyPath, filepath.Join(rulesDir, RuleTrustAnchor))
	if !report.OK {
		return nil, ruleErr("%s", strings.Join(report.Errors, "；"))
	}
	manifest := report.Manifest
	ts := time.Now().Format("20060102_150405")
	backupDir := filepath.Join(rulesDir, RuleBackupDir, ts)
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(zipPath)
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	existed := map[string]bool{}
	files := make([]string, 0, len(manifest.Files))
	for base := range manifest.Files {
		files = append(files, base)
	}
	sort.Strings(files)
	for _, base := range files {
		target := filepath.Join(rulesDir, base)
		existed[base] = fileExists(target)
		if existed[base] {
			data, err := os.ReadFile(target)
			if err != nil {
				return nil, err
			}
			if err := os.WriteFile(filepath.Join(backupDir, base), data, 0o644); err != nil {
				return nil, err
			}
		}
		// 从包内写入（已通过验签与白名单校验）
		var src io.ReadCloser
		for _, f := range zr.File {
			if f.Name == base {
				src, err = f.Open()
				break
			}
		}
		if src == nil {
			return nil, ruleErr("缺少文件：%s", base)
		}
		data, err := io.ReadAll(src)
		src.Close()
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(target, data, 0o644); err != nil {
			return nil, err
		}
	}

	st := readRuleState(rulesDir)
	inst := ruleActiveInstall{
		Name: manifest.Name, Version: manifest.PackageVersion,
		FormatVersion: manifest.Version, InstalledAt: ts, Activated: true,
		Files: files, Existed: existed, BackupDir: backupDir,
	}
	st.Active = &inst
	st.History = append(st.History, inst)
	if len(st.History) > 20 {
		st.History = st.History[len(st.History)-20:]
	}
	if err := writeRuleState(rulesDir, st); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok": true, "name": manifest.Name, "version": manifest.PackageVersion,
		"backup_dir": backupDir, "files": files,
		"public_key": report.PublicKey,
	}, nil
}

// RollbackRulePackage 回滚到安装前状态（恢复备份/删除新增文件）。
func RollbackRulePackage(rulesDir string) (map[string]any, error) {
	st := readRuleState(rulesDir)
	if st.Active == nil {
		return nil, ruleErr("没有可回滚的规则包安装记录")
	}
	active := *st.Active
	var restored, removed []string
	for _, base := range active.Files {
		target := filepath.Join(rulesDir, base)
		if active.Existed[base] {
			src := filepath.Join(active.BackupDir, base)
			if fileExists(src) {
				data, err := os.ReadFile(src)
				if err == nil && os.WriteFile(target, data, 0o644) == nil {
					restored = append(restored, base)
				}
			}
		} else if fileExists(target) {
			if os.Remove(target) == nil {
				removed = append(removed, base)
			}
		}
	}
	st.Active = nil
	st.LastRollback = map[string]any{
		"at":       time.Now().Format("2006-01-02 15:04:05"),
		"restored": restored,
		"removed":  removed,
	}
	if err := writeRuleState(rulesDir, st); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok": true, "restored": restored, "removed": removed,
		"backup_dir": active.BackupDir,
	}, nil
}

// RulePackageStatus 规则包状态（对齐 Python package_status）。
func RulePackageStatus(rulesDir string) map[string]any {
	st := readRuleState(rulesDir)
	anchor := filepath.Join(rulesDir, RuleTrustAnchor)
	allowed := make([]string, 0, len(AllowedRuleFiles))
	for k := range AllowedRuleFiles {
		allowed = append(allowed, k)
	}
	sort.Strings(allowed)
	history := st.History
	if len(history) > 5 {
		history = history[len(history)-5:]
	}
	return map[string]any{
		"active":       st.Active,
		"history":      history,
		"trust_anchor": map[string]any{"exists": fileExists(anchor), "path": anchor},
		"allowed_files": allowed,
	}
}

// 确保 errors 包引用（RulePackageError 实现标准 error 接口）。
var _ error = (*RulePackageError)(nil)

// RulePrefixWhitelist 目录前缀白名单（WP9：覆盖子目录整目录，AC-023）。
var RulePrefixWhitelist = []string{
	"classification_templates/", "fingerprints/",
}

// allowedRulePath 白名单判定：精确文件名 + 目录前缀匹配。
func allowedRulePath(base string) bool {
	if AllowedRuleFiles[base] {
		return true
	}
	for _, prefix := range RulePrefixWhitelist {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	return false
}
