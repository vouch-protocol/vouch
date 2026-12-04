package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// openAPIDoc is the part of go-sidecar/openapi.json these tests read.
type openAPIDoc struct {
	OpenAPI string `json:"openapi"`
	Paths   map[string]map[string]struct {
		Summary      string `json:"summary"`
		Description  string `json:"description"`
		NeedsConsent bool   `json:"x-vouch-needs-consent"`
		Examples     []struct {
			Name   string          `json:"name"`
			Body   json.RawMessage `json:"body"`
			Status int             `json:"status"`
		} `json:"x-vouch-examples"`
		CodeSamples []struct {
			Source string `json:"source"`
		} `json:"x-codeSamples"`
	} `json:"paths"`
}

func readOpenAPI(t *testing.T) openAPIDoc {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "openapi.json"))
	if err != nil {
		t.Fatalf("read openapi.json: %v (write it with python3 scripts/reference/gen_sidecar.py)", err)
	}
	var doc openAPIDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("openapi.json is not JSON: %v", err)
	}
	return doc
}

// TestOpenAPIMatchesRouteTable fails when a path the sidecar serves is
// missing from the OpenAPI document, or the document names a path the
// sidecar does not serve.
func TestOpenAPIMatchesRouteTable(t *testing.T) {
	doc := readOpenAPI(t)
	if doc.OpenAPI != "3.1.0" {
		t.Fatalf("openapi = %q, want 3.1.0", doc.OpenAPI)
	}
	h := &handler{cfg: serverConfig{}}
	var served, documented []string
	for path := range h.routeTable() {
		served = append(served, path)
	}
	for path := range doc.Paths {
		documented = append(documented, path)
	}
	sort.Strings(served)
	sort.Strings(documented)
	if strings.Join(served, " ") != strings.Join(documented, " ") {
		t.Fatalf("routes served %v, documented %v: run python3 scripts/reference/gen_sidecar.py", served, documented)
	}
	for path, ops := range doc.Paths {
		for method, op := range ops {
			if op.Summary == "" || op.Description == "" {
				t.Errorf("%s %s has no summary or description", method, path)
			}
			if len(op.Examples) == 0 || len(op.CodeSamples) == 0 {
				t.Errorf("%s %s has no example", method, path)
			}
		}
	}
}

// TestOpenAPIExamples sends every example in the OpenAPI document to the
// real handler and checks the status code the document gives.
func TestOpenAPIExamples(t *testing.T) {
	doc := readOpenAPI(t)
	plain := localHandler(t, newTestSigner(t), serverConfig{})
	asking := localHandler(t, newTestSigner(t), serverConfig{
		consent: &consentPolicy{mode: consentAlways, ask: &fakeAsker{answer: true}},
	})
	for path, ops := range doc.Paths {
		for method, op := range ops {
			h := plain
			if op.NeedsConsent {
				h = asking
			}
			for _, ex := range op.Examples {
				body := ""
				if len(ex.Body) > 0 {
					body = string(ex.Body)
				}
				rec := do(t, h, strings.ToUpper(method), path, body)
				if rec.Code != ex.Status {
					t.Errorf("%s %s (%s): status %d, the document says %d: %s",
						strings.ToUpper(method), path, ex.Name, rec.Code, ex.Status, rec.Body.String())
				}
				if ex.Status == http.StatusOK && !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
					t.Errorf("%s %s (%s): Content-Type %q", method, path, ex.Name, rec.Header().Get("Content-Type"))
				}
			}
		}
	}
}
