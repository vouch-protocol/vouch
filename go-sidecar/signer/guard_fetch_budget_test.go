package signer

import (
	"reflect"
	"testing"
	"time"
)

// webDocument is the DID document a did:web signer publishes for its Ed25519
// key.
func webDocument(t *testing.T, s *Signer) map[string]any {
	t.Helper()
	key, err := s.PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"id": s.DID(),
		"verificationMethod": []any{map[string]any{
			"id": s.VerificationMethodID(), "type": "Multikey", "controller": s.DID(), "publicKeyMultibase": key,
		}},
		"assertionMethod": []any{s.VerificationMethodID()},
	}
}

// One check has network.fetchBudget for all its DID documents together. Once
// it is spent the guard asks for nothing more, so the grant issuer further down
// has no key and the call is refused.
func TestAGuardStopsAskingForDocumentsOnceTheFetchBudgetIsSpent(t *testing.T) {
	company, _ := webSigner(t, "did:web:company.example")
	lead, _ := webSigner(t, "did:web:lead.example")
	agent := didKeySigner(t)
	companyURL, _ := DIDWebDocumentURL(company.DID())
	leadURL, _ := DIDWebDocumentURL(lead.DID())
	documents := map[string]map[string]any{companyURL: webDocument(t, company), leadURL: webDocument(t, lead)}
	grant := func(by *Signer, to string, parent ...map[string]any) map[string]any {
		return mustSign(t, by, SignOptions{
			Intent:      map[string]any{"action": "read", "target": "api.example", "resource": "db/x", "delegatee": to},
			ParentChain: parent, ValidSeconds: 3600,
		})
	}
	first := grant(company, lead.DID())
	chain, err := GrantChain([]map[string]any{first}, grant(lead, agent.DID(), first))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		budget  int64
		takes   time.Duration // each fetch
		allowed bool
		asked   []string
	}{
		"time for both":                  {5, time.Second, true, []string{companyURL, leadURL}},
		"just inside the budget":         {5, 4999 * time.Millisecond, true, []string{companyURL, leadURL}},
		"the first takes all of it":      {5, 5 * time.Second, false, []string{companyURL}},
		"the first takes more":           {5, time.Minute, false, []string{companyURL}},
		"the default is twenty seconds":  {0, 19 * time.Second, true, []string{companyURL, leadURL}},
		"the default, and a slow answer": {0, 20 * time.Second, false, []string{companyURL}},
	} {
		wall := time.Unix(1_800_000_000, 0)
		var asked []string
		g, err := NewGuard(GuardPolicy{
			Target: "api.example", Roots: []string{company.DID()}, DelegatesAccepted: true, Rules: allowRules(""),
			FetchBudget: tc.budget,
		}, WithGuardLog(nil), WithGuardReplayStore(NewMemoryReplayStore(10)),
			WithGuardDIDDocumentFetcher(func(url string) (map[string]any, error) {
				asked = append(asked, url)
				wall = wall.Add(tc.takes)
				return documents[url], nil
			}))
		if err != nil {
			t.Fatal(err)
		}
		g.wall = func() time.Time { return wall }
		cred := mustSign(t, agent, SignOptions{
			Intent:      map[string]any{"action": "read", "target": "api.example", "resource": "db/x"},
			ParentChain: chain, ValidSeconds: 60,
		})
		d := g.Check(cred, GuardCall{Action: "read", Resource: "db/x"})
		if d.Allowed != tc.allowed || (!tc.allowed && d.Reason != GuardReasonDidNotVerify) {
			t.Errorf("%s: %+v", name, d)
		}
		if !reflect.DeepEqual(asked, tc.asked) {
			t.Errorf("%s: asked for %v, want %v", name, asked, tc.asked)
		}
		// The next check starts with a whole budget again.
		asked = nil
		again := mustSign(t, agent, SignOptions{
			Intent:      map[string]any{"action": "read", "target": "api.example", "resource": "db/x"},
			ParentChain: chain, ValidSeconds: 60,
		})
		if g.Check(again, GuardCall{Action: "read", Resource: "db/x"}); len(asked) == 0 || asked[0] != companyURL {
			t.Errorf("%s, the next check: asked for %v", name, asked)
		}
	}
}

// The same budget holds for status lists: the first list takes all the time
// there is, so the second is not asked for, and the call is refused.
func TestAGuardStopsAskingForStatusListsOnceTheFetchBudgetIsSpent(t *testing.T) {
	id, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{MLDSA44PrivateKey: testMLDSA44(), DID: id.DID, Ed25519Seed: id.Seed, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	published := map[string]map[string]any{}
	var entries []any
	for _, url := range []string{"https://status.example/one", "https://status.example/two"} {
		list, err := NewStatusList(url, "revocation", 0)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := BuildStatusListEntry(BuildStatusListEntryOptions{StatusListCredential: url, StatusListIndex: 3})
		if err != nil {
			t.Fatal(err)
		}
		doc, err := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: s.DID(), StatusList: list})
		if err != nil {
			t.Fatal(err)
		}
		published[url], entries = resignWith(t, doc, id.Seed, s.VerificationMethodID()), append(entries, entry)
	}
	for name, tc := range map[string]struct {
		takes   time.Duration
		allowed bool
		fetches int
		note    string
	}{
		"time for both":             {time.Second, true, 2, ""},
		"the first takes all of it": {5 * time.Second, false, 1, "the status list could not be fetched"},
	} {
		wall := time.Unix(1_800_000_000, 0)
		fetches := 0
		g, err := NewGuard(GuardPolicy{
			Target: "api.example", Issuers: []string{s.DID()}, Revocation: true, Rules: allowRules(""), FetchBudget: 5,
		}, WithGuardLog(nil), WithGuardReplayStore(NewMemoryReplayStore(10)),
			WithGuardClock(func() time.Time { return later }),
			WithGuardStatusFetcher(func(url string) (map[string]any, error) {
				fetches++
				wall = wall.Add(tc.takes)
				return published[url], nil
			}))
		if err != nil {
			t.Fatal(err)
		}
		g.wall = func() time.Time { return wall }
		cred := mustSign(t, s, SignOptions{
			Intent: map[string]any{"action": "read", "target": "api.example", "resource": "db/x"}, ValidSeconds: 600,
		})
		cred["credentialStatus"] = entries
		d := g.Check(resignWith(t, cred, id.Seed, s.VerificationMethodID()), GuardCall{Action: "read", Resource: "db/x"})
		if d.Allowed != tc.allowed || d.Note != tc.note || (!tc.allowed && d.Reason != GuardReasonStatusUnavailable) {
			t.Errorf("%s: %+v", name, d)
		}
		if fetches != tc.fetches {
			t.Errorf("%s: %d lists asked for, want %d", name, fetches, tc.fetches)
		}
	}
}

// A guard is not built with a fetch budget outside the policy file's range.
func TestAGuardRefusesAFetchBudgetOutOfRange(t *testing.T) {
	for budget, built := range map[int64]bool{0: true, 1: true, 300: true, -1: false, 301: false} {
		g, err := NewGuard(GuardPolicy{Target: "api.example", AllowAnyIssuer: true, Rules: allowRules(""), FetchBudget: budget}, WithGuardLog(nil))
		if (err == nil) != built {
			t.Errorf("fetch budget %d: %v", budget, err)
		}
		if budget == 0 && (g == nil || g.policy.FetchBudget != 20) {
			t.Errorf("no fetch budget given: the guard has %+v", g)
		}
	}
}
