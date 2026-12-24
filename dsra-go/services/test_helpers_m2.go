package services

// test_helpers.go —— M2 测试辅助（避免散落）。

import (
	"encoding/json"
	"testing"

	"dsra-go/repositories"
)

func techRepoForTest(svc *Services) *repositories.TechCheckRepo {
	return repositories.NewTechCheckRepo(svc.DB)
}

func mustJSON2(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
