package repositories

// nvd_compare_test.go —— 回归：版本比较不得因超长数字段整数回绕产生负数错判。

import "testing"

func TestCompareVersionOverflowClamp(t *testing.T) {
	// 超长数字段（修复前 cur*10 累加回绕为负，比较结果错乱）
	if got := compareVersion("2.9999999999999999999999999", "2.1"); got <= 0 {
		t.Errorf("compareVersion overflow: got %d, want > 0", got)
	}
	if got := compareVersion("1.9", "1.10"); got != -1 {
		t.Errorf("1.9 vs 1.10 = %d, want -1", got)
	}
	if got := compareVersion("1.10", "1.9"); got != 1 {
		t.Errorf("1.10 vs 1.9 = %d, want 1", got)
	}
	if got := compareVersion("2.0", "2.0.0"); got != 0 {
		t.Errorf("2.0 vs 2.0.0 = %d, want 0", got)
	}
}
