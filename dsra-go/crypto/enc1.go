// Package crypto 提供 DSRA 证据加密（DSRA-ENC1 字节级兼容）与口令哈希。
//
// DSRA-ENC1 格式（与 Python 版 utils.EvidenceFileUtil 逐字节兼容）：
//
//	落盘负载 = b"DSRA-ENC1:" (10 字节魔术头) + 16 字节 IV + AES-256-CBC 密文
//	密钥     = PBKDF2-HMAC-SHA1(password, salt=b"DSRA_SALT_VALUE", 100000 次, 32 字节)
//	           （Python 侧 Crypto.Protocol.KDF.PBKDF2 默认 PRF 为 HMAC-SHA1）
//	填充     = PKCS#7（AES 块大小 16）
//
// 兼容要求（开发方案 3.2）：Python 版生成的证据文件必须可被本包解密；
// 密码默认取 config.DB_ENCRYPTION_KEY = "dsra_encryption_key"。
package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/pbkdf2"
)

// Magic 是 DSRA-ENC1 落盘文件魔术头。
const Magic = "DSRA-ENC1:"

// saltDefault 与 Python 版 EncryptionUtil.generate_key 的固定盐一致
// （仅用于历史文件兼容派生，新写入不再使用）。
const saltDefault = "DSRA_SALT_VALUE"

// DefaultKeyPassword 与 Python 版 config.DB_ENCRYPTION_KEY 默认值一致
// （仅用于历史文件兼容派生，新写入不再使用）。
const DefaultKeyPassword = "dsra_encryption_key"

const (
	blockSize  = aes.BlockSize // 16
	pbkdf2Iter = 100000
	pbkdf2Len  = 32
)

// DeriveKey 从口令派生 32 字节 AES-256 密钥（PBKDF2-HMAC-SHA1，与 Python 版一致）。
// 仅用于历史文件兼容派生（legacyFiles）。
func DeriveKey(password string) []byte {
	// nolint:staticcheck —— 必须与 Python 版 PyCryptodome PBKDF2 默认 PRF(HMAC-SHA1) 保持字节级兼容
	return pbkdf2.Key([]byte(password), []byte(saltDefault), pbkdf2Iter, pbkdf2Len, sha1.New)
}

// DeriveDefaultKey 使用默认口令派生密钥（仅历史文件兼容派生；新写入禁止使用）。
func DeriveDefaultKey() []byte { return DeriveKey(DefaultKeyPassword) }

// ---------------------------------------------------------------------------
// 随机数据密钥（审计修复 #1：证据加密密钥不再硬编码）
//
// 首次需要时生成 32 字节 CSPRNG 密钥，落盘到 data/evidence/.evidence_key
// （0600，Windows 下继承用户目录 ACL 保护）；密文与密钥同目录但密钥为隐藏文件，
// 部署环境配合磁盘加密（BitLocker/EFS）形成双重控制。
// 历史文件（Python 版或旧 Go 版写入的 DSRA-ENC1 / 明文）继续用默认口令派生读取。
// ---------------------------------------------------------------------------

// dataKeyFileLen 随机密钥长度（AES-256）。
const dataKeyFileLen = 32

// GenerateDataKey 生成 32 字节随机密钥（crypto/rand）。
func GenerateDataKey() ([]byte, error) {
	k := make([]byte, dataKeyFileLen)
	if _, err := rand.Read(k); err != nil {
		return nil, fmt.Errorf("生成证据加密密钥失败: %w", err)
	}
	return k, nil
}

// LoadOrCreateDataKey 加载（或首次创建）数据密钥文件。
// keyPath 为空时使用默认路径 data/evidence/.evidence_key（调用方 cwd 已锚定 data 上级）。
//
// fail-closed 语义（修复 P1：损坏/不可读密钥禁止静默重新生成覆盖）：
// 密钥是全部历史证据（DSRA-ENC1）的唯一解密依据，任何“读得到但不对”的情况
// 都必须终止并保留现场，否则半写/截断的密钥文件会被新钥覆盖，历史密文永久不可解。
func LoadOrCreateDataKey(keyPath string) ([]byte, error) {
	if keyPath == "" {
		keyPath = filepath.Join("data", "evidence", ".evidence_key")
	}
	// 快路径：已存在且长度合法直接返回；短读（并发首用半写窗口）或读失败
	//（Windows 共享冲突瞬态）经重试吸收——重试期内 O_EXCL 创建方完成写入。
	if raw, err := os.ReadFile(keyPath); err == nil && len(raw) == dataKeyFileLen {
		return raw, nil
	}
	if k, err := readValidDataKeyRetry(keyPath); err == nil {
		return k, nil
	} else if !os.IsNotExist(err) {
		// AUD-P1-13 相关：重试窗口结束仍无效 → 按损坏处置（保留现场 fail-closed）
		return nil, err
	}
	// 密钥不存在：O_EXCL 独占创建——并发首用只有一方成功创建，其余方经重试
	// 回读获胜方的完整密钥（各自生成会互相覆盖，证据永久不可解密）。
	k, err := GenerateDataKey()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			if kk, rerr := readValidDataKeyRetry(keyPath); rerr == nil {
				return kk, nil
			}
			return nil, fmt.Errorf("并发创建证据密钥冲突且读取失败: %w", err)
		}
		return nil, fmt.Errorf("创建证据加密密钥失败: %w", err)
	}
	if _, werr := f.Write(k); werr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("写入证据加密密钥失败: %w", werr)
	}
	if cerr := f.Close(); cerr != nil {
		return nil, fmt.Errorf("关闭证据加密密钥文件失败: %w", cerr)
	}
	// 写后回读校验（防半写）
	return readValidDataKeyRetry(keyPath)
}

// readValidDataKey 读取并校验密钥文件长度。
func readValidDataKey(keyPath string) ([]byte, error) {
	k, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	if len(k) != dataKeyFileLen {
		return nil, fmt.Errorf("证据密钥长度异常（%d，应为 %d）", len(k), dataKeyFileLen)
	}
	return k, nil
}

// corruptErr 密钥长度不符：保留现场并返回 fail-closed 错误。
func corruptErr(keyPath string, raw []byte) error {
	backup := keyPath + fmt.Sprintf(".corrupt-%d", time.Now().UnixNano())
	if cpErr := os.WriteFile(backup, raw, 0o600); cpErr != nil {
		return fmt.Errorf("证据密钥损坏（长度 %d，应为 %d），且备份副本保存失败: %w",
			len(raw), dataKeyFileLen, cpErr)
	}
	return fmt.Errorf(
		"证据密钥损坏（长度 %d，应为 %d），已保留至 %s；拒绝自动重新生成以免历史证据永久不可解密，"+
			"请从备份恢复密钥或确认丢弃后手动删除该文件",
		len(raw), dataKeyFileLen, backup)
}

// readValidDataKeyRetry 重试吸收并发半写窗口与 Windows 共享冲突瞬态：
// - 读到合法长度 → 返回密钥
// - IsNotExist → 原样返回（调用方据此走创建分支）
// - 重试窗口结束仍长度不符 → 按损坏处置（保留现场 fail-closed）
// - 其他读错误持续 → 返回最后错误
func readValidDataKeyRetry(keyPath string) ([]byte, error) {
	var lastRaw []byte
	var lastErr error
	for i := 0; i < 50; i++ {
		raw, err := os.ReadFile(keyPath)
		if err == nil && len(raw) == dataKeyFileLen {
			return raw, nil
		}
		if err == nil {
			lastRaw = raw // 半写窗口：创建方正在写入，稍后重读
			lastErr = fmt.Errorf("证据密钥长度异常（%d，应为 %d）", len(raw), dataKeyFileLen)
		} else {
			lastErr = err
			if os.IsNotExist(err) {
				return nil, os.ErrNotExist
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	if len(lastRaw) > 0 {
		return nil, corruptErr(keyPath, lastRaw)
	}
	return nil, lastErr
}

// readValidDataKeyRetry Windows 共享冲突瞬态重试（并发 rename/读窗口）。
// IsNotExist 原样返回（调用方据此走创建分支）；确定性损坏走 fail-closed。
// IsLegacyPayload 判断负载是否为历史默认口令加密（魔术头 + 可被默认密钥解出 PKCS#7）。
// 判定失败不视为错误——交给调用方按当前密钥重试。
func IsLegacyPayload(payload, currentKey []byte) bool {
	if !strings.HasPrefix(string(payload), Magic) {
		return false // 明文历史文件，与密钥无关
	}
	if _, err := OpenFilePayload(payload, currentKey); err == nil {
		return false // 当前密钥可解，非历史负载
	}
	_, err := OpenFilePayload(payload, DeriveDefaultKey())
	return err == nil
}

// pkcs7Pad / pkcs7Unpad 与 Python Crypto.Util.Padding.pad/unpad 一致。
func pkcs7Pad(data []byte, bs int) []byte {
	padLen := bs - len(data)%bs
	pad := bytes.Repeat([]byte{byte(padLen)}, padLen)
	return append(data, pad...)
}

func pkcs7Unpad(data []byte, bs int) ([]byte, error) {
	if len(data) == 0 || len(data)%bs != 0 {
		return nil, errors.New("pkcs7: invalid ciphertext length")
	}
	padLen := int(data[len(data)-1])
	if padLen < 1 || padLen > bs {
		return nil, errors.New("pkcs7: invalid padding length")
	}
	for _, b := range data[len(data)-padLen:] {
		if int(b) != padLen {
			return nil, errors.New("pkcs7: invalid padding bytes")
		}
	}
	return data[:len(data)-padLen], nil
}

// EncryptBytes 返回 16 字节 IV + AES-256-CBC 密文（对齐 Python EncryptionUtil.encrypt_bytes）。
func EncryptBytes(plain, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("aes-256 key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, blockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("read iv: %w", err)
	}
	ct := make([]byte, len(pkcs7Pad(plain, blockSize)))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ct, pkcs7Pad(plain, blockSize))
	return append(iv, ct...), nil
}

// DecryptBytes 解密 16 字节 IV + AES-256-CBC 密文（对齐 Python decrypt_bytes）。
func DecryptBytes(payload, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("aes-256 key must be 32 bytes, got %d", len(key))
	}
	if len(payload) < blockSize || len(payload)%blockSize != 0 {
		return nil, errors.New("enc1: invalid payload length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv, ct := payload[:blockSize], payload[blockSize:]
	pt := make([]byte, len(ct))
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(pt, ct)
	return pkcs7Unpad(pt, blockSize)
}

// SealFilePayload 生成含魔术头的落盘负载（对齐 EvidenceFileUtil.encrypt_file_to）。
func SealFilePayload(plain, key []byte) ([]byte, error) {
	body, err := EncryptBytes(plain, key)
	if err != nil {
		return nil, err
	}
	return append([]byte(Magic), body...), nil
}

// OpenFilePayload 解密含魔术头的负载；不含魔术头时报错（对齐 decrypt_payload 语义）。
func OpenFilePayload(payload, key []byte) ([]byte, error) {
	if !strings.HasPrefix(string(payload), Magic) {
		return nil, errors.New("不是本工具加密的证据文件")
	}
	return DecryptBytes(payload[len(Magic):], key)
}

// IsEncryptedFile 判断文件是否为 DSRA-ENC1 加密文件。
func IsEncryptedFile(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil || len(data) < len(Magic) {
		return false
	}
	return string(data[:len(Magic)]) == Magic
}

// ReadEncryptedFile 读取并解密证据文件；历史明文文件原样返回（兼容语义）。
func ReadEncryptedFile(path string, key []byte) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(string(data), Magic) {
		return data, nil // 历史明文兼容
	}
	return OpenFilePayload(data, key)
}

// ReadEncryptedFileCompat 多格式兼容读取：ENC2（当前密钥 GCM 认证）→
// ENC1（当前密钥 CBC）→ 历史（默认口令派生），明文原样返回。
// 新写入一律 ENC2（认证加密，篡改即失败）；ENC1 仅作历史兼容读取。
func ReadEncryptedFileCompat(path string, currentKey []byte) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ReadEncryptedBytesCompat(data, currentKey)
}

// ReadEncryptedBytesCompat 与 ReadEncryptedFileCompat 同语义，接受内存负载。
// 按魔术头精确分派：ENC2 失败不再回退为"明文"（曾致篡改后密文被当明文返回）。
func ReadEncryptedBytesCompat(data, currentKey []byte) ([]byte, error) {
	switch {
	case bytes.HasPrefix(data, []byte(Magic2)):
		// ENC2 认证加密：仅当前随机密钥可解，篡改/损坏在解密阶段即失败
		return OpenFilePayloadV2(data, currentKey)
	case bytes.HasPrefix(data, []byte(Magic)):
		// ENC1 历史：先当前密钥，再历史默认口令（Python/旧 Go）
		if plain, err := OpenFilePayload(data, currentKey); err == nil {
			return plain, nil
		}
		if IsLegacyPayload(data, currentKey) {
			return OpenFilePayload(data, DeriveDefaultKey())
		}
		return OpenFilePayload(data, currentKey)
	default:
		return data, nil // 无魔术头：历史明文兼容
	}
}

// WriteEncryptedFile 以 DSRA-ENC2 格式写文件。
func WriteEncryptedFile(path string, plain, key []byte) error {
	payload, err := SealFilePayloadV2(plain, key)
	if err != nil {
		return err
	}
	return os.WriteFile(path, payload, 0o600)
}

// WriteEncryptedFileInPlace 就地加密写盘（AUD-P2-24）：密文复用明文底层数组，
// 大文件（500MB 证据）峰值内存由 ~2× 降为 ~1×；密文 SHA-256 免二次读盘。
// 产出与 WriteEncryptedFile 字节序列完全一致（DSRA-ENC2），返回密文哈希小写十六进制。
func WriteEncryptedFileInPlace(dstPath string, plain []byte, key []byte) (string, error) {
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
		return "", fmt.Errorf("read nonce: %w", err)
	}
	// 就地加密：AEAD 接口明确支持 dst 与 plaintext 完全重叠（plain[:0] 作为 dst）。
	ct := gcm.Seal(plain[:0], nonce, plain, nil)
	f, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	for _, part := range [][]byte{[]byte(Magic2), nonce, ct} {
		if _, err := f.Write(part); err != nil {
			return "", err
		}
		if _, err := h.Write(part); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// HashPassword 生成 bcrypt 哈希（cost 12，与 Python bcrypt.gensalt() 默认一致）。
func HashPassword(password string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

// VerifyPassword 校验口令（兼容 Python 版任意 cost 的既有哈希）。
func VerifyPassword(password, hashed string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hashed), []byte(password)) == nil
}

// ---------------------------------------------------------------------------
// DSRA-ENC2（AES-256-GCM 认证加密）：修复 P2——ENC1（CBC 无 MAC）密文可被
// 位翻转篡改而无密码学检出。ENC2 为新写入格式（nonce 12B + GCM 密文含认证
// 标签）；读取链路兼容 ENC2/ENC1/明文（ReadEncryptedFileCompat 分派）。
// ---------------------------------------------------------------------------

const Magic2 = "DSRA-ENC2:"

// SealFilePayloadV2 生成 DSRA-ENC2 负载：魔术头 + 12 字节 nonce + GCM 密文（含认证标签）。
func SealFilePayloadV2(plain, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("aes-256 key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	final := make([]byte, 0, len(Magic2)+gcm.NonceSize()+len(plain)+gcm.Overhead())
	final = append(final, Magic2...)
	final = append(final, nonce...)
	final = gcm.Seal(final, nonce, plain, nil)
	return final, nil
}

// OpenFilePayloadV2 解密 DSRA-ENC2 负载（GCM 认证：篡改即失败）。
func OpenFilePayloadV2(payload, key []byte) ([]byte, error) {
	if !strings.HasPrefix(string(payload), Magic2) {
		return nil, errors.New("payload is not DSRA-ENC2")
	}
	body := payload[len(Magic2):]
	if len(body) < 12 {
		return nil, errors.New("ENC2 payload too short")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, body[:gcm.NonceSize()], body[gcm.NonceSize():], nil)
}
