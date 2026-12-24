package repositories

// interview_null_test.go —— nil slice JSON 序列化回归（第七轮前端崩溃根因）：
// 新项目/空结果场景 ListResults 必须返回 "[]" 而非 null（前端迭代安全）。

import (
	"strings"
	"testing"
)

func TestListResultsEmptyProjectJSON(t *testing.T) {
	db := openTestDB(t)
	repo := NewInterviewRepo(db)
	// 空项目（无访谈结果）
	resultsJSON, _, err := repo.ListResultsJSON(999)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(resultsJSON, "null") {
		t.Errorf("ListResults JSON contains null: %s", resultsJSON)
	}
	if resultsJSON != "[]" {
		t.Errorf("ListResults = %s, want []", resultsJSON)
	}
}
