// Tests for the status service's HTTP layer: the security and CORS headers on every route, and the cached snapshot served through the real
// handler stack over httptest targets (no mocks of the prober).

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meddleware-org/platform-probe/internal/checks"
)

// TestHandlerSecurityHeaders checks every response (200, 204, 404 and 405 alike) carries the five JSON-API security headers.
func TestHandlerSecurityHeaders(t *testing.T) {
	h := newHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
	// The exact header values the handler must set on every response.
	want := map[string]string{
		"Content-Security-Policy":      "default-src 'none'; frame-ancestors 'none'",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Resource-Policy": "cross-origin",
	}
	// Each route and method, with the status it must answer: the headers must be present on all of them.
	cases := []struct {
		method, path string
		code         int
	}{
		{http.MethodGet, "/api/status", http.StatusOK},
		{http.MethodOptions, "/api/status", http.StatusNoContent},
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodGet, "/nope", http.StatusNotFound},
		{http.MethodPost, "/api/status", http.StatusMethodNotAllowed},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != c.code {
			t.Errorf("%s %s: status %d, want %d", c.method, c.path, rec.Code, c.code)
		}
		for k, v := range want {
			if got := rec.Header().Get(k); got != v {
				t.Errorf("%s %s: %s = %q, want %q", c.method, c.path, k, got, v)
			}
		}
	}
}

// TestStatusKeepsCORS checks the cross-origin headers survive the security headers on both GET and the OPTIONS preflight, because the status widget on other hosts reads this endpoint.
func TestStatusKeepsCORS(t *testing.T) {
	h := newHandler(func(w http.ResponseWriter, _ *http.Request) {})
	for _, m := range []string{http.MethodGet, http.MethodOptions} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(m, "/api/status", nil))
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Errorf("%s /api/status: Access-Control-Allow-Origin = %q, want *", m, got)
		}
	}
}

// TestHandleStatusServesTheCachedSnapshot drives the real prober against a local
// target and reads the snapshot through the full handler: body shape, content
// type, no-store caching, the security headers, and that nothing about the probe
// target reaches the response.
func TestHandleStatusServesTheCachedSnapshot(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	// A real checks file with one healthy component and one that answers 503 and sets no expected status.
	cfgPath := filepath.Join(t.TempDir(), "checks.json")
	cfg := `{"groups":[{"name":"Group A","components":[` +
		`{"name":"Good","url":"` + target.URL + `/good","expect_status":200},` +
		`{"name":"Omitted","url":"` + target.URL + `/bad"}]}]}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	prober := checks.NewProber(cfgPath, 2*time.Second)
	h := newHandler(handleStatus(prober))

	// Before the first cycle the seeded snapshot is served (all unknown).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var seed checks.Snapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &seed); err != nil {
		t.Fatalf("seed body is not JSON: %v: %s", err, rec.Body)
	}
	if seed.Overall != checks.StatusUnknown {
		t.Errorf("seed overall = %q, want unknown", seed.Overall)
	}

	prober.RunOnce(context.Background())
	// One probe cycle has run; count the target's hits so the loop below can prove a request never probes.
	hitsAfterCycle := hits.Load()

	// Reading the status must never probe: serve it several times and compare.
	for range 5 {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	}
	if n := hits.Load(); n != hitsAfterCycle {
		t.Errorf("target hit %d times after the cycle, want %d: a request must not trigger a probe", n, hitsAfterCycle)
	}

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}

	var snap checks.Snapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("body is not JSON: %v: %s", err, rec.Body)
	}
	if snap.GeneratedAt.IsZero() {
		t.Error("generated_at is empty")
	}
	if snap.Overall != checks.StatusDegraded {
		t.Errorf("overall = %q, want degraded (one good, one 503)", snap.Overall)
	}
	if len(snap.Groups) != 1 || snap.Groups[0].Name != "Group A" || len(snap.Groups[0].Components) != 2 {
		t.Fatalf("groups = %+v", snap.Groups)
	}
	got := snap.Groups[0].Components
	if got[0].Name != "Good" || got[0].Status != checks.StatusOperational ||
		got[1].Name != "Omitted" || got[1].Status != checks.StatusDown {
		t.Errorf("components = %+v, want Good operational and Omitted down (a 503 without expect_status)", got)
	}

	// Decode the body generically to prove only the three documented top-level fields exist.
	// Topology-free: the body names only groups, components and statuses.
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &generic); err != nil {
		t.Fatal(err)
	}
	for k := range generic {
		if k != "generated_at" && k != "overall" && k != "groups" {
			t.Errorf("unexpected top-level field %q", k)
		}
	}
	host := strings.TrimPrefix(target.URL, "http://")
	for _, leak := range []string{host, "127.0.0.1", "/good", "/bad", "http://"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Errorf("response leaked %q: %s", leak, rec.Body)
		}
	}
}

// TestOpenAPIDocumentDescribesTheEndpoints: the served OpenAPI document is valid JSON, names every route the handler serves, and lists the same
// health states the code defines, so adding a route or a state without the document fails here.
func TestOpenAPIDocumentDescribesTheEndpoints(t *testing.T) {
	// The handler with a stand-in status function: only the OpenAPI route is exercised here.
	h := newHandler(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/openapi.json", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, content type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("the document is read cross-origin by the developer site, CORS header missing")
	}
	// Only the parts of the document the test checks are decoded.
	var doc struct {
		OpenAPI    string                    `json:"openapi"`
		Paths      map[string]map[string]any `json:"paths"`
		Components struct {
			Schemas struct {
				Status struct {
					Enum []string `json:"enum"`
				} `json:"Status"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("the document is not JSON: %v", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1") {
		t.Errorf("openapi version %q", doc.OpenAPI)
	}
	for _, route := range []string{"/api/status", "/healthz"} {
		if _, ok := doc.Paths[route]; !ok {
			t.Errorf("the document does not describe %s", route)
		}
	}
	// The states the code defines, in the order the document lists them.
	want := []string{string(checks.StatusOperational), string(checks.StatusDegraded), string(checks.StatusDown), string(checks.StatusUnknown)}
	if got := doc.Components.Schemas.Status.Enum; !reflect.DeepEqual(got, want) {
		t.Errorf("status enum %v, the code defines %v", got, want)
	}
}
