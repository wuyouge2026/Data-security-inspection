// evipack_build.go —— EVI 打包（构建助手 + EVI1/EVI2 双格式，AUD 决策⑦）。
package crypto

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/argon2"
)

// region: EVI 打包（构建助手 + EVI1/EVI2 双格式）

// buildEVIManifestZip 组装内层 ZIP（manifest 链式哈希 + 证据文件）。
// 返回 zip 字节与 manifest（供调用方记录/校验）。
func buildEVIManifestZip(sources []EVISource, meta map[string]any) ([]byte, eviManifest, error) {
	manifest := eviManifest{
		Format:    "dsra-evi",
		Version:   "1.0",
		CreatedAt: time.Now().Format("2006-01-02 15:04:05"),
		Meta:      meta,
		Entries:   []eviEntry{},
	}
	prev := "0000000000000000000000000000000000000000000000000000000000000000" // "0"*64
	type namedFile struct {
		arc  string
		data []byte
	}
	var files []namedFile
	for _, src := range sources {
		arc := src.Arc
		if arc == "" {
			arc = filepath.Base(src.Src)
		}
		data, err := os.ReadFile(src.Src)
		if err != nil {
			return nil, manifest, fmt.Errorf("读取 %s: %w", src.Src, err)
		}
		digest := sha256Hex(data)
		chain := eviChainHash(prev, arc, digest)
		manifest.Entries = append(manifest.Entries, eviEntry{
			Path: arc, Size: len(data), SHA256: digest,
			PrevHash: prev, Hash: chain,
		})
		prev = chain
		files = append(files, namedFile{arc: arc, data: data})
	}
	manifest.RootHash = prev

	// 内层 ZIP（deflate，与 Python zipfile.ZIP_DEFLATED 互读）
	zipBuf := &bytes.Buffer{}
	zw := zip.NewWriter(zipBuf)
	writeZipEntry := func(name string, data []byte) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, manifest, err
	}
	if err := writeZipEntry("manifest.json", manifestJSON); err != nil {
		return nil, manifest, err
	}
	for _, f := range files {
		if err := writeZipEntry(f.arc, f.data); err != nil {
			return nil, manifest, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, manifest, err
	}
	return zipBuf.Bytes(), manifest, nil
}

func eviWriteOut(outPath string, payload []byte) (string, error) {
	if dir := filepath.Dir(outPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(outPath, payload, 0o600); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(outPath)
	if err != nil {
		return outPath, nil
	}
	return abs, nil
}

// BuildEVI 生成取证包（EVI1：PBKDF2-HMAC-SHA1 + AES-256-CBC，Python 字节级兼容）。
func BuildEVI(sources []EVISource, outPath, password string, meta map[string]any) (string, error) {
	if password == "" {
		return "", errors.New("取证包口令不能为空")
	}
	if len(sources) == 0 {
		return "", errors.New("没有可打包的文件")
	}
	raw, _, err := buildEVIManifestZip(sources, meta)
	if err != nil {
		return "", err
	}
	salt := make([]byte, eviSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := eviDerive(password, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	padded := pkcs7Pad(raw, aes.BlockSize)
	iv := make([]byte, eviIVLen)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	payload := make([]byte, 0, len(EVIMagic)+eviSaltLen+eviIVLen+len(padded))
	payload = append(payload, []byte(EVIMagic)...)
	payload = append(payload, salt...)
	payload = append(payload, iv...)
	mode := cipher.NewCBCEncrypter(block, iv)
	ct := make([]byte, len(padded))
	mode.CryptBlocks(ct, padded)
	payload = append(payload, ct...)
	return eviWriteOut(outPath, payload)
}

// BuildEVI2 生成取证包（EVI2，AUD 决策⑦：Argon2id 派生 + AES-256-GCM 认证加密）。
// 密码非空；meta 为附加元信息。读取侧 VerifyEVI 按魔术头自动协商双格式。
func BuildEVI2(sources []EVISource, outPath, password string, meta map[string]any) (string, error) {
	if password == "" {
		return "", errors.New("取证包口令不能为空")
	}
	if len(sources) == 0 {
		return "", errors.New("没有可打包的文件")
	}
	raw, _, err := buildEVIManifestZip(sources, meta)
	if err != nil {
		return "", err
	}
	salt := make([]byte, eviSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, evi2Argon2Time, evi2Argon2Memory, evi2Argon2Threads, eviKeyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	payload := make([]byte, 0, len(EVIMagic2)+eviSaltLen+len(nonce)+len(raw)+gcm.Overhead())
	payload = append(payload, []byte(EVIMagic2)...)
	payload = append(payload, salt...)
	payload = append(payload, nonce...)
	payload = gcm.Seal(payload, nonce, raw, nil)
	return eviWriteOut(outPath, payload)
}

// decryptEVI1 解密 EVI1（PBKDF2-HMAC-SHA1 + AES-256-CBC，Python 兼容格式）。
func decryptEVI1(payload []byte, password string) ([]byte, error) {
	body := payload[len(EVIMagic):]
	if len(body) < eviSaltLen+eviIVLen+aes.BlockSize {
		return nil, errors.New("文件长度不足（截断或损坏）")
	}
	salt, iv, ct := body[:eviSaltLen], body[eviSaltLen:eviSaltLen+eviIVLen], body[eviSaltLen+eviIVLen:]
	if len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("密文长度不是块对齐（损坏）")
	}
	block, err := aes.NewCipher(eviDerive(password, salt))
	if err != nil {
		return nil, fmt.Errorf("解密失败: %v", err)
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	return pkcs7Unpad(pt, aes.BlockSize)
}

// decryptEVI2 解密 EVI2（Argon2id 派生 + AES-256-GCM，认证标签自动校验）。
func decryptEVI2(payload []byte, password string) ([]byte, error) {
	body := payload[len(EVIMagic2):]
	if len(body) < eviSaltLen+evi2NonceLen {
		return nil, errors.New("文件长度不足（截断或损坏）")
	}
	salt, nonce, ct := body[:eviSaltLen], body[eviSaltLen:eviSaltLen+evi2NonceLen], body[eviSaltLen+evi2NonceLen:]
	key := argon2.IDKey([]byte(password), salt, evi2Argon2Time, evi2Argon2Memory, evi2Argon2Threads, eviKeyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("解密失败: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("解密失败: %v", err)
	}
	raw, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("解密失败（口令错误或包被篡改）: %w", err)
	}
	return raw, nil
}
