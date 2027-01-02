package crypto

// zipcrypto.go —— 交付包加密（N4）：传统 PKWARE ZipCrypto 写入器。
//
// 与 Python utils_zipcrypto.py 逐字节兼容（互验：Python zipfile 可解密读取 + CRC 校验）：
//
//	ZIP 结构按 PKWARE APPNOTE 手工构造：
//	    [local header][12B 加密头][加密的压缩数据]... [central directory][EOCD]
//	- 仅实现"写"路径（生成口令保护 ZIP，WinRAR/7-Zip/Python zipfile 均可解密读取）；
//	- 压缩：raw deflate（wbits=-15 等价，无 zlib 头）；
//	- 加密头：11 随机字节 + 1 校验字节（CRC 高字节）；
//	- 口令由评估人员当面/安全渠道告知客户（不含在包内任何位置）。

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"hash/crc32"
	"os"
	"time"
)

// ZipCryptoEncryptor ZipCrypto 密钥流（加密方向）。
type ZipCryptoEncryptor struct {
	key0, key1, key2 uint32
}

// NewZipCryptoEncryptor 以口令初始化密钥（与 Python __init__ 一致）。
func NewZipCryptoEncryptor(password string) *ZipCryptoEncryptor {
	z := &ZipCryptoEncryptor{key0: 0x12345678, key1: 0x23456789, key2: 0x34567890}
	for _, ch := range []byte(password) {
		z.update(ch)
	}
	return z
}

// crc32Update CRC32 单字节推进（IEEE 多项式，与 zlib.crc32/_crc32_byte 一致）。
func crc32Update(crc uint32, b byte) uint32 {
	return (crc >> 8) ^ crc32.IEEETable[((crc^uint32(b))&0xFF)]
}

func (z *ZipCryptoEncryptor) update(b byte) {
	z.key0 = crc32Update(z.key0, b)
	z.key1 = (z.key1 + (z.key0 & 0xFF)) * 134775813 + 1
	z.key2 = crc32Update(z.key2, byte(z.key1>>24))
}

// streamByte 密钥流字节。
func (z *ZipCryptoEncryptor) streamByte() byte {
	temp := (z.key2 | 2) & 0xFFFF
	return byte(((temp * (temp ^ 1)) >> 8) & 0xFF)
}

// Encrypt 加密明文（先异或密钥流，再以明文推进密钥——与 Python encrypt 一致）。
func (z *ZipCryptoEncryptor) Encrypt(data []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		ks := z.streamByte()
		out[i] = b ^ ks
		z.update(b)
	}
	return out
}

// cryptHeader 12 字节加密头：11 随机 + 1 校验字节（CRC 高字节）。
func (z *ZipCryptoEncryptor) cryptHeader(checkByte byte, randomFill []byte) []byte {
	raw := make([]byte, 12)
	copy(raw, randomFill)
	raw[11] = checkByte
	return z.Encrypt(raw)
}

// ZipEntry 打包条目（Src 文件路径；Arc 包内名，空 = 文件名）。
type ZipEntry struct {
	Src string
	Arc string
}

// dosDateTime DOS 时间戳。
func dosDateTime(t time.Time) (dosTime, dosDate uint16) {
	if t.Year() < 1980 {
		return 0, 0
	}
	dosDate = uint16((t.Year()-1980)<<9 | int(t.Month())<<5 | t.Day())
	dosTime = uint16(t.Hour()<<11 | t.Minute()<<5 | t.Second()/2)
	return
}

// rawDeflate raw deflate 压缩（无 zlib 头，等价 zlib.compressobj(9, DEFLATED, -15)）。
func rawDeflate(data []byte) []byte {
	buf := &bytes.Buffer{}
	w, _ := flate.NewWriter(buf, flate.BestCompression)
	_, _ = w.Write(data)
	_ = w.Close()
	return buf.Bytes()
}

// CreateEncryptedZip 生成 ZipCrypto 加密 ZIP（多文件，口令非空）。
func CreateEncryptedZip(entries []ZipEntry, zipPath, password string, arcPrefix string) error {
	if password == "" {
		return errors.New("口令不能为空")
	}
	if len(entries) == 0 {
		return errors.New("没有可打包的文件")
	}
	type packed struct {
		name     string
		dosTime  uint16
		dosDate  uint16
		crc      uint32
		payload  []byte
		rawLen   uint32
		offset   uint32
	}
	var central []packed
	var out bytes.Buffer
	var offset uint32

	for _, e := range entries {
		arc := e.Arc
		if arc == "" {
			arc = filepath.Base(e.Src)
		}
		// AUD-P2-07：归一化归档名——拒绝绝对路径/盘符/.. 段（防 zip-slip，
		// 风险落在解压方机器上）。
		arc = strings.ReplaceAll(arc, "\\", "/")
		if filepath.IsAbs(e.Arc) || strings.HasPrefix(arc, "/") ||
			strings.Contains(arc, "../") || regexp.MustCompile(`^[A-Za-z]:`).MatchString(arc) {
			return fmt.Errorf("归档名非法（防 zip-slip）：%q", e.Arc)
		}
		raw, err := os.ReadFile(e.Src)
		if err != nil {
			return fmt.Errorf("读取 %s: %w", e.Src, err)
		}
		arc = arcPrefix + arc
		nameBytes := []byte(arc)
		for i := range nameBytes {
			if nameBytes[i] == '\\' {
				nameBytes[i] = '/'
			}
		}
		crc := crc32.ChecksumIEEE(raw)
		comp := rawDeflate(raw)
		zc := NewZipCryptoEncryptor(password)
		randHead := make([]byte, 11)
		if _, err := rand.Read(randHead); err != nil {
			return err
		}
		encHead := zc.cryptHeader(byte(crc>>24), randHead)
		encData := zc.Encrypt(comp)
		payload := append(encHead, encData...)
		mt, err := os.Stat(e.Src)
		var dosTime, dosDate uint16
		if err == nil {
			dosTime, dosDate = dosDateTime(mt.ModTime())
		}

		var local [30]byte
		binary.LittleEndian.PutUint32(local[0:], 0x04034B50)
		binary.LittleEndian.PutUint16(local[4:], 20)
		binary.LittleEndian.PutUint16(local[6:], 0x0801) // 加密标志
		binary.LittleEndian.PutUint16(local[8:], 8)      // deflate
		binary.LittleEndian.PutUint16(local[10:], dosTime)
		binary.LittleEndian.PutUint16(local[12:], dosDate)
		binary.LittleEndian.PutUint32(local[14:], crc)
		binary.LittleEndian.PutUint32(local[18:], uint32(len(payload)))
		binary.LittleEndian.PutUint32(local[22:], uint32(len(raw)))
		binary.LittleEndian.PutUint16(local[26:], uint16(len(nameBytes)))
		binary.LittleEndian.PutUint16(local[28:], 0)

		out.Write(local[:])
		out.Write(nameBytes)
		out.Write(payload)

		central = append(central, packed{
			name: string(nameBytes), dosTime: dosTime, dosDate: dosDate,
			crc: crc, payload: payload, rawLen: uint32(len(raw)), offset: offset,
		})
		offset += uint32(30 + len(nameBytes) + len(payload))
	}

	cdStart := offset
	var cdBuf bytes.Buffer
	for _, c := range central {
		var hdr [46]byte
		binary.LittleEndian.PutUint32(hdr[0:], 0x02014B50)
		binary.LittleEndian.PutUint16(hdr[4:], 20)  // version made by
		binary.LittleEndian.PutUint16(hdr[6:], 20)  // version needed
		binary.LittleEndian.PutUint16(hdr[8:], 0x0801)
		binary.LittleEndian.PutUint16(hdr[10:], 8)
		binary.LittleEndian.PutUint16(hdr[12:], c.dosTime)
		binary.LittleEndian.PutUint16(hdr[14:], c.dosDate)
		binary.LittleEndian.PutUint32(hdr[16:], c.crc)
		binary.LittleEndian.PutUint32(hdr[20:], uint32(len(c.payload)))
		binary.LittleEndian.PutUint32(hdr[24:], c.rawLen)
		binary.LittleEndian.PutUint16(hdr[28:], uint16(len(c.name)))
		binary.LittleEndian.PutUint32(hdr[42:], c.offset)
		cdBuf.Write(hdr[:])
		cdBuf.WriteString(c.name)
	}
	cd := cdBuf.Bytes()
	out.Write(cd)

	var eocd [22]byte
	binary.LittleEndian.PutUint32(eocd[0:], 0x06054B50)
	binary.LittleEndian.PutUint16(eocd[8:], uint16(len(central)))
	binary.LittleEndian.PutUint16(eocd[10:], uint16(len(central)))
	binary.LittleEndian.PutUint32(eocd[12:], uint32(len(cd)))
	binary.LittleEndian.PutUint32(eocd[16:], cdStart)
	out.Write(eocd[:])

	if dir := filepath.Dir(zipPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(zipPath, out.Bytes(), 0o600)
}
