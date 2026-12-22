package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClientRetriesWritesWithSingleIdempotencyKeyAndRequestID(t *testing.T) {
	var mu sync.Mutex
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		w.Header().Set("Content-Type", "application/problem+json")
		switch len(keys) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":503,"code":"service.unavailable","detail":"busy","request_id":"req-1"}`))
		case 2:
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"status":409,"code":"idempotency.in_progress","detail":"in flight","request_id":"req-2"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(Tenant{ID: "t-1", Slug: "acme", DisplayName: "Acme"})
		}
	}))
	defer srv.Close()

	c, err := New(srv.URL, "spapi_test", "acme", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	c.Backoff = time.Millisecond

	var out Tenant
	if err := c.do(context.Background(), http.MethodPut, "/api/v1/tenant/settings", map[string]any{"single_admin_mode": true}, &out); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.Slug != "acme" || len(keys) != 3 || keys[0] == "" || keys[0] != keys[1] || keys[1] != keys[2] {
		t.Fatalf("expected 3 attempts with identical Idempotency-Key, got %+v %v", out, keys)
	}
}

func TestClientProblemIncludesRequestIDAndRejectsBadCA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"status":422,"code":"policy.invalid","detail":"bad cedar","request_id":"req-99"}`))
	}))
	defer srv.Close()

	c, err := New(srv.URL, "spapi_test", "acme", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	err = c.do(context.Background(), http.MethodPost, "/api/v1/vault/policy-changes", map[string]any{}, nil)
	if err == nil || !strings.Contains(err.Error(), "[request req-99]") || !strings.Contains(err.Error(), "policy.invalid") {
		t.Fatalf("unexpected error: %v", err)
	}

	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWithCA("https://app.seponio.com", "spapi_test", "acme", "", "test", bad); err == nil {
		t.Fatal("expected error for invalid ca_cert_file")
	}
}
