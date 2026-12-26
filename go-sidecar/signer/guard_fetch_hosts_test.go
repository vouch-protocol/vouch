package signer

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

// webSigner is a signer for a did:web identity.
func webSigner(t *testing.T, did string) (*Signer, ed25519.PublicKey) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{MLDSA44PrivateKey: testMLDSA44(), DID: did, Ed25519Seed: seed, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	return s, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

// A did:web issuer whose host is not in network.fetchHosts is refused
// before its key is looked up; a listed host (with or without :443) is
// looked up and accepted; another port on a listed name is a different host.
func TestAGuardLooksUpDIDsOnlyOnListedHosts(t *testing.T) {
	intent := map[string]any{"action": "read", "target": "api.example", "resource": "db/x"}
	for _, tc := range []struct {
		did     string
		hosts   []string
		allowed bool
	}{
		{"did:web:evil.example", []string{"trusted.example"}, false},
		{"did:web:evil.example", []string{"EVIL.example"}, true},
		{"did:web:evil.example", []string{"evil.example:443"}, true},
		{"did:web:evil.example%3A443", []string{"evil.example"}, true},
		{"did:web:evil.example%3A8443", []string{"evil.example"}, false},
		{"did:web:sub.trusted.example", []string{"trusted.example"}, false},
		{"did:web:evil.example", nil, true},
	} {
		s, pub := webSigner(t, tc.did)
		lookups := 0
		g, err := NewGuard(GuardPolicy{
			Target: "api.example", Issuers: []string{tc.did}, FetchHosts: tc.hosts, Rules: allowRules(""),
		}, WithGuardLog(nil), WithGuardReplayStore(NewMemoryReplayStore(10)),
			WithGuardKeyResolver(func(string) (ed25519.PublicKey, error) { lookups++; return pub, nil }))
		if err != nil {
			t.Fatal(err)
		}
		cred, err := s.Sign(SignOptions{Intent: intent})
		if err != nil {
			t.Fatal(err)
		}
		d := g.Check(cred, GuardCall{Action: "read", Resource: "db/x"})
		if d.Allowed != tc.allowed {
			t.Errorf("%s under %v: allowed=%v (%+v), want %v", tc.did, tc.hosts, d.Allowed, d, tc.allowed)
			continue
		}
		if !tc.allowed {
			if d.Reason != GuardReasonDidNotVerify || d.Detail != GuardDetailFailed || d.Note != "host not in fetchHosts" {
				t.Errorf("%s under %v: refusal %+v", tc.did, tc.hosts, d)
			}
			if lookups != 0 {
				t.Errorf("%s under %v: looked up %d times", tc.did, tc.hosts, lookups)
			}
		}
	}
}

// The key resolver is never asked about a did:web DID on a host outside
// network.fetchHosts, even one the pre-check does not see.
func TestAGuardResolverRefusesUnlistedHosts(t *testing.T) {
	g, err := NewGuard(GuardPolicy{
		Target: "api.example", AllowAnyIssuer: true, FetchHosts: []string{"trusted.example"}, Rules: allowRules(""),
	}, WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	for did, want := range map[string]bool{
		"did:web:trusted.example":           true,
		"did:web:trusted.example:users:bob": true,
		"did:web:evil.example":              false,
		"did:web:trusted.example%3A8080":    false,
		"did:web:%zz":                       false,
		"did:web:":                          false,
		"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK": true,
	} {
		if got := g.mayFetchDID(did); got != want {
			t.Errorf("%s: may fetch %v, want %v", did, got, want)
		}
	}
}

// A delegation link naming a did:web host outside network.fetchHosts is
// refused before anything is fetched.
func TestAGuardChecksEveryDelegationLinkHost(t *testing.T) {
	agent := didKeySigner(t)
	g, err := NewGuard(GuardPolicy{
		Target: "api.example", AllowAnyIssuer: true, DelegatesAccepted: true,
		FetchHosts: []string{"trusted.example"}, Rules: allowRules(""),
	}, WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	cred, err := agent.Sign(SignOptions{
		Intent: map[string]any{"action": "read", "target": "api.example", "resource": "db/x"},
		DelegationChain: []map[string]any{{
			"issuer": "did:web:trusted.example", "subject": "did:web:evil.example",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := g.Check(cred, GuardCall{Action: "read", Resource: "db/x"})
	if d.Allowed || d.Note != "host not in fetchHosts" {
		t.Fatalf("a link on an unlisted host: %+v", d)
	}
}

// A status list on a host outside network.fetchHosts is never fetched, and
// the credential is refused as its status cannot be read.
func TestAGuardFetchesStatusListsOnlyFromListedHosts(t *testing.T) {
	id, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{MLDSA44PrivateKey: testMLDSA44(), DID: id.DID, Ed25519Seed: id.Seed, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	const url = "https://evil.example:8443/status/1"
	list, err := NewStatusList(url, "revocation", 0)
	if err != nil {
		t.Fatal(err)
	}
	index, err := list.AllocateIndex()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := BuildStatusListEntry(BuildStatusListEntryOptions{StatusListCredential: url, StatusListIndex: index})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: s.DID(), StatusList: list})
	if err != nil {
		t.Fatal(err)
	}
	doc = resignWith(t, doc, id.Seed, s.VerificationMethodID())
	intent := map[string]any{"action": "read", "target": "api.example", "resource": "db/x"}
	later := time.Now().Add(time.Minute)
	for _, tc := range []struct {
		hosts   []string
		allowed bool
	}{
		{[]string{"trusted.example"}, false},
		{[]string{"evil.example"}, false},
		{[]string{"evil.example:8443"}, true},
		{nil, true},
	} {
		fetches := 0
		g, err := NewGuard(GuardPolicy{
			Target: "api.example", Issuers: []string{s.DID()}, Revocation: true, FetchHosts: tc.hosts,
			Rules: allowRules(""),
		}, WithGuardLog(nil), WithGuardReplayStore(NewMemoryReplayStore(10)),
			WithGuardClock(func() time.Time { return later }),
			WithGuardStatusFetcher(func(string) (map[string]any, error) { fetches++; return doc, nil }))
		if err != nil {
			t.Fatal(err)
		}
		cred, err := s.Sign(SignOptions{Intent: intent, CredentialStatus: entry, ValidSeconds: 600})
		if err != nil {
			t.Fatal(err)
		}
		d := g.Check(cred, GuardCall{Action: "read", Resource: "db/x"})
		if d.Allowed != tc.allowed {
			t.Errorf("hosts %v: allowed=%v (%+v), want %v", tc.hosts, d.Allowed, d, tc.allowed)
		}
		if !tc.allowed && (fetches != 0 || d.Reason != GuardReasonStatusUnavailable) {
			t.Errorf("hosts %v: %d fetches, refusal %+v", tc.hosts, fetches, d)
		}
	}
}
