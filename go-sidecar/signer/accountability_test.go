package signer

// The audit trail, outcomes, history, limits on a permission and actions that
// wait, against the shared vectors and with damaged input.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	auditDID      = "did:web:agent.example"
	auditKey      = "1UIH2hlJd9z0atv+wrwudbUtWopCGE/t/cAAJPDj6No="
	auditMultikey = "z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs"
	auditOtherKey = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="
)

func auditSigner() map[string]any {
	return map[string]any{
		"did": auditDID, "verificationMethod": auditDID + "#key-1",
		"created": "2026-01-01T00:00:00Z", "seed": "FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=",
		// These tests are about other rules: record_proofs_test.go has the two signatures.
		"postQuantum": false,
	}
}

func auditVector(t *testing.T, name string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func must(t *testing.T) func(map[string]any, error) map[string]any {
	return func(answer map[string]any, err error) map[string]any {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}
}

func documentText(t *testing.T, answer map[string]any) string {
	t.Helper()
	if text, ok := answer["document"].(string); ok {
		return text
	}
	text, err := json.Marshal(answer["document"])
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func TestHistoryMatchesTheSharedVector(t *testing.T) {
	vector := auditVector(t, "agent-history/vector.json")
	folder, _ := filepath.Abs(filepath.Join("..", "..", "test-vectors", "agent-history"))
	folder += "/"
	names := map[string]string{
		"audit_trails": "auditTrails", "audit_heads": "auditHeads", "audit_head_key": "auditHeadKey",
		"flight_recorders": "flightRecorders", "vitals_dirs": "vitalsDirs", "live_passes": "livePasses", "log_public_key": "logPublicKey",
	}
	for _, item := range vector["cases"].([]any) {
		c := item.(map[string]any)
		params := map[string]any{"did": vector["did"], "requirePostQuantum": false}
		for arg, value := range c["args"].(map[string]any) {
			name := arg
			if renamed, ok := names[arg]; ok {
				name = renamed
			}
			if arg != "keys" && arg != "audit_head_key" && arg != "log_public_key" {
				var paths []any
				for _, p := range value.([]any) {
					paths = append(paths, folder+p.(string))
				}
				value = paths
			}
			params[name] = value
		}
		got := must(t)(BuildHistory(params))
		text, _ := json.Marshal(got)
		var plain map[string]any
		dec := json.NewDecoder(strings.NewReader(strings.ReplaceAll(string(text), folder, "")))
		dec.UseNumber()
		if err := dec.Decode(&plain); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(plain, c["answer"]) {
			t.Fatalf("history %v:\n got %v\nwant %v", c["name"], plain, c["answer"])
		}
		table := must(t)(RenderTable(map[string]any{"did": plain["did"], "records": plain["records"]}))
		if table["table"] != c["table"] {
			t.Fatalf("table %v: %v", c["name"], table["table"])
		}
	}
	if _, err := BuildHistory(map[string]any{"did": "nobody"}); err == nil {
		t.Fatal("history needs a DID")
	}
	if _, err := BuildHistory(map[string]any{"did": "did:key:z", "fn": "open"}); err == nil {
		t.Fatal("history takes no fn")
	}
}

func TestDeliberationMatchesTheSharedVector(t *testing.T) {
	for _, item := range auditVector(t, "deliberation/vector.json")["cases"].([]any) {
		c := item.(map[string]any)
		params := map[string]any{}
		for name, value := range c["request"].(map[string]any) {
			if name != "fn" {
				params[name] = value
			}
		}
		got := must(t)(CheckExecution(params))
		if got["reason"] != c["expected"] {
			t.Errorf("%v: got %v, want %v", c["name"], got["reason"], c["expected"])
		}
	}
}

func TestTheAuditTrailShowsEveryChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	trail, err := OpenAuditTrail(path, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range auditVector(t, "audit-trail/vectors.json")["entries"].([]any) {
		e := item.(map[string]any)
		decision, _ := e["decision"].(string)
		got := must(t)(trail.Append(AuditEntry{
			Action: e["action"].(string), Actor: e["actor"].(string), Resource: e["resource"].(string),
			Decision: decision, Timestamp: e["timestamp"].(string),
		}))
		if got["entryHash"] != e["entry_hash"] {
			t.Fatalf("hash %v", got["entryHash"])
		}
	}
	before, _ := os.ReadFile(path)
	for _, big := range []any{1e20, json.Number("18446744073709551616")} {
		if _, err := trail.Append(AuditEntry{Action: "x", Metadata: map[string]any{"n": big}}); err == nil {
			t.Fatalf("%v was recorded", big)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("a refused entry wrote something")
	}

	head := documentText(t, must(t)(trail.SignedHead(auditSigner())))
	if must(t)(trail.Verify(head, auditKey))["ok"] != true || must(t)(trail.Verify(head, auditOtherKey))["ok"] != false {
		t.Fatal("head check")
	}
	proven, err := OpenAuditTrail(path, head, auditKey)
	if err != nil || proven.ProvenCount() != 2 {
		t.Fatal("proven count", err)
	}
	exported := documentText(t, must(t)(trail.SignedExport(auditSigner())))
	export := func(text, key string) any {
		return must(t)(VerifyExport(map[string]any{"document": text, "publicKey": key, "requirePostQuantum": false}))["ok"]
	}
	if export(exported, auditKey) != true || export(exported, auditOtherKey) != false ||
		export(strings.Replace(exported, "read_file", "rm_file", 1), auditKey) != false {
		t.Fatal("export check")
	}

	os.WriteFile(path, []byte(strings.Replace(string(before), "read_file", "rm_file", 1)), 0o600)
	if must(t)(ReadAuditTrail(path, "", ""))["ok"] != false {
		t.Fatal("a changed line did not show")
	}
	if _, err := OpenAuditTrail(path, "", ""); err == nil {
		t.Fatal("a changed trail opened")
	}
	os.WriteFile(path, before[:strings.IndexByte(string(before), '\n')+1], 0o600)
	if must(t)(ReadAuditTrail(path, head, auditKey))["ok"] != false {
		t.Fatal("the head did not show the cut")
	}
}

func TestOutcomesAreCommittedAndAttested(t *testing.T) {
	commit := must(t)(CommitOutcome(map[string]any{
		"signer": auditSigner(), "claim": map[string]any{"price": 10},
		"settlement": map[string]any{"method": "oracle", "resolutionCriteria": "close"},
	}))
	commitment := documentText(t, commit)
	holds := func(text, key string) any {
		return must(t)(VerifyCommitment(map[string]any{"commitment": text, "publicKey": key, "requirePostQuantum": false}))["ok"]
	}
	if holds(commitment, auditKey) != true || holds(commitment, auditOtherKey) != false ||
		holds(strings.Replace(commitment, "oracle", "friend", 1), auditKey) != false {
		t.Fatal("commitment check")
	}
	attested := documentText(t, must(t)(AttestOutcome(map[string]any{
		"signer": auditSigner(), "commitment": commitment,
		"outcome": map[string]any{"price": 11}, "secret": commit["secret"],
	})))
	check := func(text string) any {
		return must(t)(VerifyAttestation(map[string]any{
			"attestation": text, "publicKey": auditKey, "commitment": commitment, "committerPublicKey": auditKey,
			"requirePostQuantum": false,
		}))["ok"]
	}
	if check(attested) != true || check(strings.Replace(attested, "11", "12", 1)) != false {
		t.Fatal("attestation check")
	}
	if _, err := AttestOutcome(map[string]any{
		"signer": auditSigner(), "commitment": commitment,
		"outcome": map[string]any{}, "claim": map[string]any{"price": 99},
	}); err == nil {
		t.Fatal("a claim that was not committed was attested")
	}
}

func TestALimitedPermissionHoldsItsLimits(t *testing.T) {
	link := documentText(t, must(t)(BuildCapability(map[string]any{
		"signer": auditSigner(), "to": "did:web:helper.example",
		"attenuation": map[string]any{"action": []any{"pay"}},
		"caveats": []any{map[string]any{"id": "c1", "type": "value_ceiling",
			"params": map[string]any{"field": "amount", "max": 100}}},
		"validFrom": "2026-01-01T00:00:00Z", "now": "2026-01-01T00:00:00Z",
	})))
	ask := func(text string, amount int) map[string]any {
		return map[string]any{
			"chain": []any{text}, "context": map[string]any{"action": "pay", "amount": amount},
			"rootIssuer": auditDID, "now": "2026-01-01T00:10:00Z", "requirePostQuantum": false,
		}
	}
	key := func(string) (string, error) { return auditMultikey, nil }
	allowed := func(params map[string]any, keyOf func(string) (string, error), revoked func(string) (bool, error)) any {
		return must(t)(VerifyCapability(params, keyOf, revoked))["ok"]
	}
	if allowed(ask(link, 50), key, nil) != true {
		t.Fatal("within the limit was refused")
	}
	down := func(string) (bool, error) { return false, errors.New("down") }
	gone := func(string) (bool, error) { return true, nil }
	for name, got := range map[string]any{
		"over the limit":   allowed(ask(link, 101), key, nil),
		"no key":           allowed(ask(link, 50), nil, nil),
		"a changed link":   allowed(ask(strings.Replace(link, "helper.example", "thief.example", 1), 50), key, nil),
		"revoked":          allowed(ask(link, 50), key, gone),
		"a lookup is down": allowed(ask(link, 50), key, down),
	} {
		if got != false {
			t.Errorf("%s was allowed", name)
		}
	}
}
