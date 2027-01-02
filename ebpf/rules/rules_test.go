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
		Chain     bool            `json:"chainBreaker"`
		Canonical string          `json:"canonical"`
		Digest    string          `json:"digest"`
	} `json:"compile"`
	Refuse []struct {
		Name  string          `json:"name"`
		Scope json.RawMessage `json:"scope"`
		Chain bool            `json:"chainBreaker"`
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
	return compileRawIn(t, scope, false)
}

func compileRawIn(t *testing.T, scope json.RawMessage, chain bool) (RuleSet, error) {
	t.Helper()
	grant := `{"credentialSubject": {"intent": {"kernelScope": ` + string(scope) + `}}}`
	return CompileGrantIn([]byte(grant), chain)
}

func TestVectorsCompile(t *testing.T) {
	v := loadVectors(t)
	if v.Profile != ProfileID {
		t.Fatalf("profile %q, want %q", v.Profile, ProfileID)
	}
	for _, c := range v.Compile {
		set, err := compileRawIn(t, c.Scope, c.Chain)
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
		if _, err := compileRawIn(t, c.Scope, c.Chain); err == nil {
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

// A host name the network stack would read as an IPv4 address is refused, in
// every inet_aton form: hex, octal, short, mixed case.
func TestHostWrittenAsAnotherIPFormIsRefused(t *testing.T) {
	hosts := []string{
		"0x7f000001", "0X7F000001", "0x7F00a001", "0xc0000201", "0x0", "0xffffffff",
		"127.0x1", "127.0.0x1", "0x7f.0x0.0x0.0x1", "0177.0x1", "10.0.0xff", "10.0xffff",
	}
	for _, h := range hosts {
		for _, kind := range []string{"connect", "icmp"} {
			entry := map[string]any{"kind": kind, "host": h}
			if kind == "connect" {
				entry["port"] = 443
			}
			scope, _ := json.Marshal([]any{entry})
			_, err := compileRaw(t, scope)
			if err == nil || !strings.Contains(err.Error(), "IP address written another way") {
				t.Errorf("%s %q: got %v", kind, h, err)
			}
		}
	}
	for _, h := range []string{"0x7f000001.", "127.0x1.", "017700000001", "0177.0.0.01", "0x7f.1", "127.1", "2130706433"} {
		scope, _ := json.Marshal([]any{map[string]any{"kind": "connect", "host": h, "port": 443}})
		if _, err := compileRaw(t, scope); err == nil {
			t.Errorf("%q: accepted", h)
		}
	}
}

func TestNamesThatOnlyLookLikeNumbersAreKept(t *testing.T) {
	for _, h := range []string{"0x", "0xg1", "0x7f.example", "cafe", "09a", "0x100000000", "1.2.3.0x100", "1.2.3.4.0x5", "deadbeef"} {
		scope, _ := json.Marshal([]any{map[string]any{"kind": "connect", "host": h, "port": 443}})
		if _, err := compileRaw(t, scope); err != nil {
			t.Errorf("%q: %v", h, err)
		}
	}
}

// The Go rule gives the same answer as the Rust core's is_inet_aton_address
// (and glibc inet_aton) on the edges of each form.
func TestIsInetAtonAddressEdges(t *testing.T) {
	cases := map[string]bool{
		"0": true, "00": true, "08": false, "0x": false, "0x.1": false,
		"0xffffffff": true, "0x100000000": false, "4294967295": true, "4294967296": false,
		"1.16777215": true, "1.16777216": false, "1.2.65535": true, "1.2.65536": false,
		"1.2.3.255": true, "1.2.3.256": false, "256.1": false, "1.2.3.4.5": false,
		"1.2.3.4.": false, "": false, "0xffffffffffffffffff": false, "1..2": false,
	}
	for h, want := range cases {
		if got := isInetAtonAddress(h); got != want {
			t.Errorf("isInetAtonAddress(%q) = %v, want %v", h, got, want)
		}
	}
}
