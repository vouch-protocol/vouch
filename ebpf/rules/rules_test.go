package rules

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type vectors struct {
	Profile string `json:"profile"`
	Compile []struct {
		Name      string          `json:"name"`
		Scope     json.RawMessage `json:"scope"`
		Canonical string          `json:"canonical"`
		Digest    string          `json:"digest"`
	} `json:"compile"`
	Refuse []struct {
		Name  string          `json:"name"`
		Scope json.RawMessage `json:"scope"`
	} `json:"refuse"`
	Narrower []struct {
		Name   string          `json:"name"`
		Parent json.RawMessage `json:"parent"`
		Child  json.RawMessage `json:"child"`
		OK     bool            `json:"ok"`
	} `json:"narrower"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "kernel-rules", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func compileRaw(t *testing.T, scope json.RawMessage) (RuleSet, error) {
	t.Helper()
	grant := `{"credentialSubject": {"intent": {"kernelScope": ` + string(scope) + `}}}`
	return CompileGrant([]byte(grant))
}

func TestVectorsCompile(t *testing.T) {
	v := loadVectors(t)
	if v.Profile != ProfileID {
		t.Fatalf("profile %q, want %q", v.Profile, ProfileID)
	}
	for _, c := range v.Compile {
		set, err := compileRaw(t, c.Scope)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if got := string(set.Canonical()); got != c.Canonical {
			t.Errorf("%s: canonical form\n got %s\nwant %s", c.Name, got, c.Canonical)
		}
		if got := set.Digest(); got != c.Digest {
			t.Errorf("%s: digest %s, want %s", c.Name, got, c.Digest)
		}
	}
}

func TestVectorsRefuse(t *testing.T) {
	for _, c := range loadVectors(t).Refuse {
		if _, err := compileRaw(t, c.Scope); err == nil {
			t.Errorf("%s: accepted", c.Name)
		}
	}
}

func TestVectorsNarrower(t *testing.T) {
	for _, c := range loadVectors(t).Narrower {
		parent, err := compileRaw(t, c.Parent)
		if err != nil {
			t.Fatal(err)
		}
		child, err := compileRaw(t, c.Child)
		if err != nil {
			t.Fatal(err)
		}
		err = CheckNarrower(child, parent)
		if (err == nil) != c.OK {
			t.Errorf("%s: CheckNarrower = %v, want ok=%v", c.Name, err, c.OK)
		}
	}
}

func TestSameScopeSameDigest(t *testing.T) {
	a, err := compileRaw(t, json.RawMessage(`[
		{"kind": "file", "path": "/b", "ops": ["read"]},
		{"kind": "file", "path": "/a", "ops": ["write", "read"]},
		{"kind": "connect", "host": "Example.com", "port": 443}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := compileRaw(t, json.RawMessage(`[
		{"kind": "connect", "port": 443, "host": "example.com"},
		{"kind": "file", "path": "/a/", "ops": ["read"]},
		{"kind": "file", "path": "/a", "ops": ["write"]},
		{"kind": "file", "path": "//b", "ops": ["read"]}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest() != b.Digest() {
		t.Fatalf("the same scope written two ways gave two digests:\n%s\n%s", a.Canonical(), b.Canonical())
	}
}

func TestCheckRefusesTamperedRuleSet(t *testing.T) {
	set, err := compileRaw(t, json.RawMessage(`[{"kind": "file", "path": "/srv", "ops": ["read"]}]`))
	if err != nil {
		t.Fatal(err)
	}
	digest := set.Digest()
	if err := set.Check(digest); err != nil {
		t.Fatalf("Check on an untouched rule set: %v", err)
	}
	tampered := set
	tampered.Rules = append([]Rule(nil), set.Rules...)
	tampered.Rules[0].Ops = []string{"read", "write"}
	if err := tampered.Check(digest); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("Check on a widened rule set: %v", err)
	}
	if err := set.Check(strings.Replace(digest, digest[5:6], "x", 1)); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("Check against a changed digest: %v", err)
	}
}

func TestFileAnswer(t *testing.T) {
	set, err := compileRaw(t, json.RawMessage(`[
		{"kind": "file", "path": "/srv", "ops": ["read"]},
		{"kind": "file", "path": "/srv/out", "ops": ["write"]},
		{"kind": "file", "path": "/srv/out/once", "ops": ["read"], "singleUse": true}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path        string
		read, write bool
		single      bool
		covered     bool
	}{
		{"/srv", true, false, false, true},
		{"/srv/x", true, false, false, true},
		{"/srv/out/y", true, true, false, true},
		{"/srv/out/once", true, true, true, true},
		{"/srv/out/once/deeper", true, true, true, true},
		{"/srvx", false, false, false, false},
		{"/", false, false, false, false},
	}
	for _, c := range cases {
		a := set.FileAnswer(c.path)
		if a.Ops["read"] != c.read || a.Ops["write"] != c.write || a.SingleUse != c.single || a.Covered != c.covered {
			t.Errorf("%s: %+v", c.path, a)
		}
	}
}

// An icmp rule names a host and no port, and merges by host alone.
func TestICMPRuleShape(t *testing.T) {
	set, err := Compile([]any{
		map[string]any{"kind": "icmp", "host": "GW.example.com"},
		map[string]any{"kind": "icmp", "host": "gw.example.com", "ops": []any{"ping"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Rules) != 1 || set.Rules[0].Kind != KindICMP || set.Rules[0].Host != "gw.example.com" || set.Rules[0].SingleUse {
		t.Fatalf("rules %+v", set.Rules)
	}
	want := `{"profile":"vouch-kernel-rules/1","rules":[{"host":"gw.example.com","kind":"icmp","ops":["ping"],"singleUse":false}]}`
	if got := string(set.Canonical()); got != want {
		t.Fatalf("canonical %s, want %s", got, want)
	}
}
