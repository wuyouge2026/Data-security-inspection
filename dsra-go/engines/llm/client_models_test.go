package llm

// client_models_test.go —— ListModels 冒烟：OpenAI 兼容响应解析 + Bearer 头 +
// 非 200 报错 + 空基址回退默认。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListModelsParsesAndSendsBearer(t *testing.T) {
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"qwen2.5:7b"},{"id":"llama3:8b"}]}`))
	}))
	defer srv.Close()

	models, err := ListModels(srv.URL, "sk-test", 5)
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	// 实现契约：模型列表排序后返回
	if len(models) != 2 || models[0] != "llama3:8b" || models[1] != "qwen2.5:7b" {
		t.Errorf("models = %+v", models)
	}
	if gotAuth != "Bearer sk-test" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if !strings.HasSuffix(gotPath, "/models") {
		t.Errorf("request path = %q", gotPath)
	}
}

func TestListModelsNon200Errors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("denied"))
	}))
	defer srv.Close()
	if _, err := ListModels(srv.URL, "", 5); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("non-200 must error, got: %v", err)
	}
}

func TestListModelsEmptyBaseFallsBackToDefault(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = w.Write([]byte(`{"data":[{"id":"fallback-model"}]}`))
	}))
	defer srv.Close()
	t.Setenv("DSRA_LLM_API_BASE", srv.URL)
	models, err := ListModels("", "", 5)
	if err != nil {
		t.Fatalf("fallback ListModels: %v", err)
	}
	if len(models) != 1 {
		t.Errorf("models = %+v", models)
	}
	if gotHost != strings.TrimPrefix(srv.URL, "http://") {
		t.Errorf("request went to %q, want env base %q", gotHost, srv.URL)
	}
}
