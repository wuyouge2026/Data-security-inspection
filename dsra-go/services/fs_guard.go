package services

// fs_guard.go —— 导入文件大小上限（修复 P2 开放项：xlsx/pcap/JSON 整文件
// 读入内存，zip 炸弹 / GB 级文件可造成内存耗尽；导入入口统一限额）。

import (
	"fmt"
	"os"
)

// 导入文件大小上限（按入口风险分级）。
const (
	MaxVulnImportBytes = 100 << 20 // 漏洞库 JSON/CSV（100MB）
	MaxDepthInputBytes = 100 << 20 // 深度引擎/流量/接口画像输入（100MB）
	MaxEvidenceBytes   = 500 << 20 // 证据材料上传（500MB，允许大附件）
)

// errIfFileTooLarge 校验文件大小上限；超限返回带实际/上限大小的错误。
func errIfFileTooLarge(path string, maxBytes int64, label string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Size() > maxBytes {
		return fmt.Errorf("%s 文件过大（%d MB，超过上限 %d MB）", label, st.Size()>>20, maxBytes>>20)
	}
	return nil
}
