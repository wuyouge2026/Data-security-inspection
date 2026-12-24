package repositories

import "strings"

// NormalizeTargetType 归一化 target_type：空值回退列默认（CHECK 约束仅允许三值）。
func NormalizeTargetType(tt string) string {
	switch tt {
	case "企业", "业务系统", "个人信息":
		return tt
	}
	return "企业"
}

var _ = strings.TrimSpace
