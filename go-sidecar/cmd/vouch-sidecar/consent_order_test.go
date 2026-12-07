package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// In first-use mode a grant the signer would refuse is refused before the
// person is asked, and approval is remembered only once a grant is signed.
func TestFirstUseGrantApprovalNeedsASignedGrant(t *testing.T) {
	for _, path := range []string{"/sign", "/sign/hybrid"} {
		s := newTestSigner(t)
		ask := &fakeAsker{answer: true}
		h := localHandler(t, s, serverConfig{
			token:               "tok",
			allowedOrigins:      map[string]bool{extOrigin: true},
			policy:              grantPolicy(t, "true"),
			consent:             &consentPolicy{mode: consentFirstUse, ask: ask},
			defaultValidSeconds: 300,
			maxValidSeconds:     3600,
		})
		for _, body := range []string{
			`{"intent":{"action":"read.file","target":"report","resource":"https://api.example.com/reports/1","delegatee":null}}`,
			`{"intent":{"action":"read.file","target":"report","resource":"https://api.example.com/reports/1","delegatee":"not a did"}}`,
			`{"intent":{"action":"read.file","target":"report","resource":"https://api.example.com/reports/1","delegatee":"` + s.DID() + `"}}`,
		} {
			rec := do(t, h, http.MethodPost, path, body, fromOrigin(extOrigin, "tok"))
			if rec.Code == http.StatusOK || rec.Code >= 500 {
				t.Fatalf("%s %s: status %d: %s", path, body, rec.Code, rec.Body.String())
			}
		}
		if len(ask.asked) != 0 {
			t.Fatalf("%s: asked %d questions about grants the signer refuses", path, len(ask.asked))
		}
		// A real grant is asked about once, then remembered.
		ask.answer = false
		if rec := do(t, h, http.MethodPost, path, grantIntent, fromOrigin(extOrigin, "tok")); rec.Code != http.StatusForbidden || len(ask.asked) != 1 {
			t.Fatalf("%s: declined grant: %d, asked %d", path, rec.Code, len(ask.asked))
		}
		ask.answer = true
		for i := 0; i < 2; i++ {
			if rec := do(t, h, http.MethodPost, path, grantIntent, fromOrigin(extOrigin, "tok")); rec.Code != http.StatusOK {
				t.Fatalf("%s: approved grant: %d %s", path, rec.Code, rec.Body.String())
			}
		}
		if len(ask.asked) != 2 {
			t.Fatalf("%s: asked %d times, want 2", path, len(ask.asked))
		}
	}
}

// An approval is remembered only when the caller confirms the signature was
// made; an approval followed by a failed signature asks again next time.
func TestFirstUseApprovalIsKeptOnlyAfterSigning(t *testing.T) {
	ask := &fakeAsker{answer: true}
	c := &consentPolicy{mode: consentFirstUse, ask: ask}
	ctx := context.Background()
	ok, signed := c.approve(ctx, consentForGrant, extOrigin, "q")
	if !ok || len(ask.asked) != 1 {
		t.Fatal("first question")
	}
	_ = signed // the signature failed: not confirmed
	ok, signed = c.approve(ctx, consentForGrant, extOrigin, "q")
	if !ok || len(ask.asked) != 2 {
		t.Fatalf("an unconfirmed approval was remembered: asked %d", len(ask.asked))
	}
	signed()
	if ok, _ := c.approve(ctx, consentForGrant, extOrigin, "q"); !ok || len(ask.asked) != 2 {
		t.Fatalf("a confirmed approval was not remembered: asked %d", len(ask.asked))
	}
	if !strings.Contains(ask.asked[0], "q") {
		t.Fatal("question text")
	}
}
