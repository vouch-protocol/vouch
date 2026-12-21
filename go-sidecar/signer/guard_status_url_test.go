package signer

import (
	"testing"
	"time"
)

// A status list URL that is not https, or that carries a user name or
// password, is never handed to the status fetcher, with or without
// network.fetchHosts.
func TestAGuardFetchesStatusListsOnlyOverPlainHTTPS(t *testing.T) {
	id, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{DID: id.DID, Ed25519Seed: id.Seed, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	intent := map[string]any{"action": "read", "target": "api.example", "resource": "db/x"}
	later := time.Now().Add(time.Minute)
	for _, tc := range []struct {
		url     string
		hosts   []string
		allowed bool
	}{
		{"https://allowed.example/status/1", []string{"allowed.example"}, true},
		{"https://allowed.example/status/1", nil, true},
		{"HTTPS://allowed.example/status/1", []string{"allowed.example"}, true},
		{"http://allowed.example/status/1", []string{"allowed.example"}, false},
		{"http://allowed.example/status/1", nil, false},
		{"https://attacker:secret@allowed.example/status/1", []string{"allowed.example"}, false},
		{"https://attacker@allowed.example/status/1", []string{"allowed.example"}, false},
		{"https://attacker@allowed.example/status/1", nil, false},
		{"https://@allowed.example/status/1", nil, false},
		{"ftp://allowed.example/status/1", nil, false},
	} {
		list, err := NewStatusList(tc.url, "revocation", 0)
		if err != nil {
			t.Fatal(err)
		}
		index, err := list.AllocateIndex()
		if err != nil {
			t.Fatal(err)
		}
		entry, err := BuildStatusListEntry(BuildStatusListEntryOptions{StatusListCredential: tc.url, StatusListIndex: index})
		if err != nil {
			t.Fatal(err)
		}
		doc, err := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: s.DID(), StatusList: list})
		if err != nil {
			t.Fatal(err)
		}
		doc = resignWith(t, doc, id.Seed, s.VerificationMethodID())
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
			t.Errorf("%s hosts %v: allowed=%v (%+v), want %v", tc.url, tc.hosts, d.Allowed, d, tc.allowed)
		}
		if !tc.allowed && (fetches != 0 || d.Reason != GuardReasonStatusUnavailable) {
			t.Errorf("%s hosts %v: %d fetches, refusal %+v", tc.url, tc.hosts, fetches, d)
		}
		// The log says why; the caller is not told.
		if !tc.allowed && (d.Note != "a status list URL is https with no user name or password" || d.Detail != "") {
			t.Errorf("%s: note %q, detail %q", tc.url, d.Note, d.Detail)
		}
	}
}

// urlHost writes an IPv6 literal with its port in brackets, the way
// network.fetchHosts lists it.
func TestURLHostBracketsIPv6WithAPort(t *testing.T) {
	for in, want := range map[string]string{
		"https://[::1]:8443/x":         "[::1]:8443",
		"https://[2001:DB8::1]:443/x":  "[2001:db8::1]:443",
		"https://[::1]/x":              "::1",
		"https://Status.Example:8443/": "status.example:8443",
		"https://status.example/":      "status.example",
	} {
		got, ok := urlHost(in)
		if !ok || got != want {
			t.Errorf("urlHost(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if hostListed("::1:8443", []string{"[::1]:8443"}) {
		t.Error("an unbracketed IPv6 host with a port matched a listed one")
	}
}
