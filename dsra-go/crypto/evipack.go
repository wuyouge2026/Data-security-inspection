package crypto

// evipack.go —— 取证包（DSRA-EVI1）：链式哈希 + AES-256-CBC 加密单文件。
//
// 与 Python evidence_package.py 格式逐字节兼容（黄金样例互验）：
//
//	落盘负载 = b"DSRA-EVI1:" (10 字节魔术头) + salt(16) + iv(16) + AES-256-CBC 密文
//	密钥     = PBKDF2-HMAC-SHA1(password, salt, 100_000 次, 32 字节)
//	           （Python 侧 Crypto.Protocol.KDF.PBKDF2 默认 PRF 为 HMAC-SHA1）
//	填充     = PKCS#7（AES 块大小 16）
//	内层     = ZIP(deflate)：
//	    manifest.json  {format:"dsra-evi", version:"1.0", created_at,
//	                    meta:{...}, entries:[{path,size,sha256,prev_hash,hash}],
//	                    root_hash}
//	    <证据文件...>
//	链式哈希：chain_i = sha256(prev_hash + path + sha256(file_i))（UTF-8 拼接），
//	          prev 首值 = "0"*64；root_hash = 最后一个 chain。
//
// 校验：解密 → 解包 → 逐文件 sha256 比对 → 链式 hash 校验 → root_hash 校验。

import (
	"archive/zip"
	"bytes"
	"crypto/sha1" // nolint: 与 Python PBKDF2 默认 PRF(HMAC-SHA1) 字节级兼容
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/pbkdf2"
)

// EVIMagic 是 DSRA-EVI1 取证包魔术头。
const EVIMagic = "DSRA-EVI1:"

// eviPBKDF2Iter / eviKeyLen 与 Python 一致（PBKDF2 默认 PRF HMAC-SHA1）。
const (
	eviPBKDF2Iter = 100000
	eviKeyLen     = 32
	eviSaltLen    = 16
	eviIVLen      = 16
)

// EVIMagic2 是 DSRA-EVI2 取证包魔术头（AUD 决策⑦：GCM + Argon2id）。
const EVIMagic2 = "DSRA-EVI2:"

// EVI2 参数：Argon2id（time=1, memory=64MB, threads=4）+ AES-256-GCM 认证加密。
// Python 侧互验工具仅支持 EVI1——EVI2 为 Go 侧新格式（读取自动协商双格式）。
const (
	evi2Argon2Time    = 1
	evi2Argon2Memory  = 64 * 1024 // KiB
	evi2Argon2Threads = 4
	evi2NonceLen      = 12 // GCM 标准 nonce
)

// EVISource 取证包源文件（Src 读取路径；Arc 包内归档名，空 = 文件名）。
type EVISource struct {
	Src string
	Arc string
}

// eviManifest 取证包清单（JSON 字段名与 Python 版一致）。
type eviManifest struct {
	Format    string        `json:"format"`
	Version   string        `json:"version"`
	CreatedAt string        `json:"created_at"`
	Meta      map[string]any `json:"meta"`
	Entries   []eviEntry    `json:"entries"`
	RootHash  string        `json:"root_hash"`
}

// eviEntry 单文件链式哈希条目。
type eviEntry struct {
	Path     string `json:"path"`
	Size     int    `json:"size"`
	SHA256   string `json:"sha256"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// sha256Hex 与 Python _sha256_bytes 一致。
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// eviDerive 从口令派生 32 字节密钥（PBKDF2-HMAC-SHA1，与 Python 一致）。
func eviDerive(password string, salt []byte) []byte {
	return pbkdf2.Key([]byte(password), salt, eviPBKDF2Iter, eviKeyLen, sha1.New)
}

// eviChainHash 链式哈希：sha256(prev + arc + digest)（字符串 UTF-8 拼接）。
func eviChainHash(prev, arc, digest string) string {
	return sha256Hex([]byte(prev + arc + digest))
}

// BuildEVI 生成加密取证包（对齐 Python build_evi）。
//
// EVIVerifyResult 取证包校验结果（结构对齐 Python verify_evi 返回值）。
type EVIVerifyResult struct {
	OK       bool             `json:"ok"`
	Manifest eviManifest      `json:"manifest"`
	Errors   []string         `json:"errors"`
	Files    []EVIVerifiedFile `json:"files"`
}

// EVIVerifiedFile 校验通过的文件。
type EVIVerifiedFile struct {
	Path string `json:"path"`
	Size int    `json:"size"`
}

// VerifyEVI 解密并校验取证包：按魔术头分派 EVI2（GCM+Argon2id）/ EVI1（兼容读取）。
// 校验内容相同：文件哈希 + 链式 hash + root_hash。
func VerifyEVI(path, password string) EVIVerifyResult {
	result := EVIVerifyResult{OK: false, Errors: []string{}, Files: []EVIVerifiedFile{}}
	fail := func(msg string) EVIVerifyResult {
		result.Errors = append(result.Errors, msg)
		result.OK = false
		return result
	}

	payload, err := os.ReadFile(path)
	if err != nil {
		return fail(fmt.Sprintf("读取失败: %v", err))
	}
	var raw []byte
	switch {
	case bytes.HasPrefix(payload, []byte(EVIMagic2)):
		raw, err = decryptEVI2(payload, password)
	case bytes.HasPrefix(payload, []byte(EVIMagic)):
		raw, err = decryptEVI1(payload, password)
	default:
		return fail("不是 DSRA-EVI 取证包")
	}
	if err != nil {
		return fail(err.Error())
	}

	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return fail(fmt.Sprintf("内层 ZIP 解包失败: %v", err))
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
	manifestJSON, err := readZip("manifest.json")
	if err != nil {
		return fail("缺少 manifest.json")
	}
	if err := json.Unmarshal(manifestJSON, &result.Manifest); err != nil {
		return fail(fmt.Sprintf("manifest 解析失败: %v", err))
	}
	prev := "0000000000000000000000000000000000000000000000000000000000000000"
	for _, entry := range result.Manifest.Entries {
		data, err := readZip(entry.Path)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("缺少文件：%s", entry.Path))
			continue
		}
		if sha256Hex(data) != entry.SHA256 {
			result.Errors = append(result.Errors, fmt.Sprintf("文件哈希不匹配：%s", entry.Path))
		}
		if entry.PrevHash != prev {
			result.Errors = append(result.Errors, fmt.Sprintf("链式哈希断裂：%s", entry.Path))
		}
		chain := eviChainHash(prev, entry.Path, entry.SHA256)
		if chain != entry.Hash {
			result.Errors = append(result.Errors, fmt.Sprintf("链式哈希不匹配：%s", entry.Path))
		}
		prev = chain
		result.Files = append(result.Files, EVIVerifiedFile{Path: entry.Path, Size: entry.Size})
	}
	if result.Manifest.RootHash != prev {
		result.Errors = append(result.Errors, "root_hash 不匹配（包内容被改动）")
	}
	result.OK = len(result.Errors) == 0
	return result
}
