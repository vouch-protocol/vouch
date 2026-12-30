package signer

import (
	"testing"
	"time"
)

// A fleet chain counts only while the status lists it was checked with count:
// a grant's list that ends while the store answers gets the answer a check at
// that time gives.
func TestAFleetGrantListThatEndsWhileTheStoreAnswersIsRefused(t *testing.T) {
	c := newLateClock().onWallClock(t)
	root := newListIssuer(t, c, "https://status.example/root", 100)
	device := didKeySigner(t)
	intent := map[string]any{"action": "charge", "target": "api.bank", "resource": "https://api.bank/invoices"}
	granted := map[string]any{"delegatee": device.DID()}
	for k, v := range intent {
		granted[k] = v
	}
	grant := signLate(t, root.signer, c, SignOptions{Intent: granted, ValidSeconds: 3600, CredentialStatus: root.entry})
	var slow bool
	store := movingStore{c: c, slow: &slow, inner: NewMemoryReplayStore(10)}
	check := func() FleetResult {
		action, err := device.Sign(SignOptions{Intent: intent, ValidFrom: c.now, ValidSeconds: 40})
		if err != nil {
			t.Fatal(err)
		}
		return VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
			TrustedRoot:   map[string][]byte{root.signer.DID(): root.signer.PublicKeyEd25519()},
			ReplayStore:   store,
			StatusFetcher: func(string) (map[string]any, error) { return root.list, nil },
		})
	}
	const refused = "credential 0 failed verification"
	for _, tc := range []struct {
		to time.Duration
		ok bool
	}{{130 * time.Second, true}, {135 * time.Second, false}} {
		c.at(129 * time.Second)
		c.to, slow = tc.to, true
		got := check()
		c.to, slow = 0, false
		if got.OK != tc.ok || (!tc.ok && got.Reason != refused) {
			t.Fatalf("store answers at %v: %+v", tc.to, got)
		}
	}
	c.at(135 * time.Second)
	if direct := check(); direct.OK || direct.Reason != refused {
		t.Fatalf("checked at that time: %+v", direct)
	}
}

// An identity chain counts only while every credential in it does, after the
// action's store answers too.
func TestAnIdentityChainCredentialThatEndsWhileTheStoreAnswersIsRefused(t *testing.T) {
	for _, which := range []string{"identity", "recognized", "root"} {
		t.Run(which, func(t *testing.T) {
			c := newLateClock().onWallClock(t)
			root, issuer, agent := didKeySigner(t), didKeySigner(t), didKeySigner(t)
			life := func(name string) int {
				if name == which {
					return 100
				}
				return 365 * 86400
			}
			rootCred, err := BuildRootOfTrust(root, RootOfTrustOptions{Name: "Root", ValidSeconds: life("root"), ValidFrom: c.start})
			if err != nil {
				t.Fatal(err)
			}
			rec, err := BuildRecognizedIssuer(root, RecognizedIssuerOptions{IssuerDID: issuer.DID(), ValidSeconds: life("recognized"), ValidFrom: c.start})
			if err != nil {
				t.Fatal(err)
			}
			ident, err := BuildAgentIdentityCredential(issuer, BuildAgentIdentityCredentialOptions{
				SubjectDID: agent.DID(), Attributes: map[string]any{"owner": "Acme"}, ValidSeconds: life("identity"), ValidFrom: c.start,
			})
			if err != nil {
				t.Fatal(err)
			}
			var slow bool
			store := movingStore{c: c, slow: &slow, inner: NewMemoryReplayStore(10)}
			check := func() IdentityChainResult {
				action, err := agent.Sign(SignOptions{Intent: validIntent(), ValidFrom: c.now, ValidSeconds: 60})
				if err != nil {
					t.Fatal(err)
				}
				return VerifyIdentityChain(VerifyIdentityChainOptions{
					IdentityCredential:         ident,
					RecognizedIssuerCredential: rec,
					RootCredential:             rootCred,
					TrustedRoot:                root.DID(),
					RequiredAction:             ActionIssueAgentIdentity,
					ActionCredential:           action,
					ReplayStore:                store,
				})
			}
			refused := map[string]string{"identity": "identity_", "recognized": "recognized_issuer_", "root": "root_"}[which] + "expired"
			for _, tc := range []struct {
				to time.Duration
				ok bool
			}{{130 * time.Second, true}, {135 * time.Second, false}} {
				c.at(129 * time.Second)
				c.to, slow = tc.to, true
				got := check()
				c.to, slow = 0, false
				if got.Ok != tc.ok || (!tc.ok && got.Reason != refused) {
					t.Fatalf("store answers at %v: %+v", tc.to, got)
				}
			}
			c.at(135 * time.Second)
			if direct := check(); direct.Ok || direct.Reason != refused {
				t.Fatalf("checked at that time: %+v", direct)
			}
		})
	}
}

// The end rule reads every time on a document, the same way for a credential
// and for a status list.
func TestTheEarliestEndReadsEveryTimeOnADocument(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(s int) string { return start.Add(time.Duration(s) * time.Second).Format(time.RFC3339) }
	for _, tc := range []struct {
		held  map[string]any
		need  bool
		end   int
		found bool
		bad   bool
	}{
		{map[string]any{"validUntil": at(100), "proof": map[string]any{"expires": at(50)}}, true, 50, true, false},
		{map[string]any{"validUntil": at(200), "proof": []any{map[string]any{"expires": at(300)}, map[string]any{}}}, true, 200, true, false},
		{map[string]any{"proof": map[string]any{}}, false, 0, false, false},
		{map[string]any{"proof": map[string]any{}}, true, 0, true, true},
		{map[string]any{"validUntil": "not a time"}, false, 0, true, true},
		{map[string]any{"validUntil": at(200), "proof": []any{map[string]any{"expires": 7}}}, false, 0, true, true},
		{nil, true, 0, true, true},
	} {
		end, found, err := earliestEnd(tc.held, tc.need)
		if found != tc.found || (err != nil) != tc.bad {
			t.Fatalf("%v: found=%v err=%v", tc.held, found, err)
		}
		if !tc.bad && found && !end.Equal(start.Add(time.Duration(tc.end)*time.Second)) {
			t.Fatalf("%v: end=%v", tc.held, end)
		}
	}
}
