package signer

// Signed records carry two signatures, Ed25519 and ML-DSA, and every check
// asks for both: test-vectors/record-proofs/vector.json through this package's
// functions, and each function that signs, with the real defaults.

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

func realDefaults(t *testing.T) {
	t.Helper()
	before := pqdefault.Classical
	pqdefault.Classical = false
	t.Cleanup(func() { pqdefault.Classical = before })
}

func filled(value any, given map[string]any) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for name, member := range v {
			out[name] = filled(member, given)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = filled(item, given)
		}
		return out
	case string:
		if put, ok := given[v]; ok {
			return put
		}
	}
	return value
}

func mldsaOf(t *testing.T, text string) sign.PublicKey {
	t.Helper()
	_, raw, err := MultikeyDecode(text)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseMLDSAPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestEveryRecordNeedsBothSignatures(t *testing.T) {
	realDefaults(t)
	vector := auditVector(t, "record-proofs/vector.json")
	keys := vector["keys"].(map[string]any)
	owner, stranger := keys["signer"].(map[string]any), keys["stranger"].(map[string]any)
	did, key := owner["did"].(string), owner["ed25519"].(string)
	_, rawKey, err := MultikeyDecode(key)
	if err != nil {
		t.Fatal(err)
	}
	type asked struct {
		request  map[string]any
		document string
		checking RecordChecking
	}
	record := func(check func(record, key any, options ...RecordChecking) (RecordCheck, error)) func(asked) (any, error) {
		return func(a asked) (any, error) { return check(a.document, key, a.checking) }
	}
	dated := func(check func(record, key any, opts VerifyRecordOptions) (RecordCheck, error)) func(asked) (any, error) {
		return func(a asked) (any, error) {
			at, err := time.Parse(time.RFC3339, a.request["at"].(string))
			if err != nil {
				return nil, err
			}
			audience, _ := a.request["audience"].(string)
			return check(a.document, key, VerifyRecordOptions{RecordChecking: a.checking, At: at, Audience: audience})
		}
	}
	plain := func(check func(map[string]any) (map[string]any, error)) func(asked) (any, error) {
		return func(a asked) (any, error) {
			delete(a.request, "fn")
			return check(a.request)
		}
	}
	checks := map[string]func(asked) (any, error){
		"auditExport":        plain(VerifyExport),
		"humanOversight":     plain(VerifyOversight),
		"outcomeCommitment":  plain(VerifyCommitment),
		"outcomeAttestation": plain(VerifyAttestation),
		"treeHead":           plain(VerifyTreeHead),
		"deliberationIntent": plain(VerifyIntent),
		"auditHead": func(a asked) (any, error) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			if err := os.WriteFile(path, []byte(a.request["text"].(string)), 0o600); err != nil {
				return nil, err
			}
			return ReadAuditTrail(path, a.document, key, a.checking)
		},
		"budget": func(a asked) (any, error) {
			now, err := time.Parse(time.RFC3339, a.request["now"].(string))
			if err != nil {
				return nil, err
			}
			return NewBudgetVerifier(a.document, BudgetVerifierOptions{
				PublicKey: key, AgentDID: a.request["agentDid"].(string), Store: NewMemoryLimitStore(0), RecordChecking: a.checking,
			}).CheckPayment("5", PaymentOptions{Currency: "USD", Now: now})
		},
		"stateReceipt":       record(VerifyStateReceipt),
		"penaltyReceipt":     record(VerifyPenaltyReceipt),
		"dispute":            record(VerifyDispute),
		"disputeResolution":  record(VerifyDisputeResolution),
		"reputationSnapshot": dated(VerifyReputationCredential),
		"reputationProof":    dated(VerifyReputationProof),
		"capability": func(a asked) (any, error) {
			delete(a.request, "fn")
			delete(a.request, "answers")
			second, _ := a.checking.MLDSAPublicKey.(string)
			return VerifyCapability(a.request, func(string) (string, error) { return key, nil }, nil,
				func(string) (string, error) { return second, nil })
		},
		"governorDecision": func(a asked) (any, error) {
			ok, reason, err := VerifyDecisionRecord(a.document, did, key, a.checking)
			return map[string]any{"ok": ok, "reason": reason}, err
		},
		"authorityState": func(a asked) (any, error) {
			binding := AuthorityBinding{Trusted: map[string]ed25519.PublicKey{did: rawKey}}
			binding.RequirePostQuantum = a.checking.RequirePostQuantum
			if text, ok := a.checking.MLDSAPublicKey.(string); ok {
				binding.MLDSAKeys = map[string]sign.PublicKey{did: mldsaOf(t, text)}
			}
			passport, err := VerifyAuthorityStateBoundText([]byte(a.document), binding, a.request["now"].(string), 30)
			return map[string]any{"ok": passport != nil}, err
		},
	}
	// Media, tools and integrations are checked in their own packages.
	elsewhere := map[string]bool{
		"inferenceProvenance": true, "attributionManifest": true, "toolDescriptor": true,
		"integrationResponse": true, "conformanceReceipt": true,
	}
	count := 0
	for kind, value := range vector["records"].(map[string]any) {
		held := value.(map[string]any)
		check := checks[kind]
		if check == nil {
			if !elsewhere[kind] {
				t.Errorf("no check for %s", kind)
			}
			continue
		}
		proofs := held["proofs"].(map[string]any)
		for _, item := range vector["cases"].([]any) {
			c := item.(map[string]any)
			var proof any
			switch names := c["proof"].(type) {
			case string:
				proof = proofs[names]
			case []any:
				list := []any{}
				for _, name := range names {
					list = append(list, proofs[name.(string)])
				}
				proof = list
			}
			document := map[string]any{"proof": proof}
			for name, member := range held["document"].(map[string]any) {
				document[name] = member
			}
			text, err := core.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			a := asked{document: string(text)}
			var mldsa any
			switch c["keys"] {
			case "both":
				mldsa = owner["mldsa"]
			case "wrongMldsa":
				mldsa = stranger["mldsa"]
			}
			a.checking.MLDSAPublicKey = mldsa
			if both, ok := c["requirePostQuantum"].(bool); ok {
				a.checking.RequirePostQuantum = Bool(both)
			}
			a.request = filled(held["check"].(map[string]any)["request"], map[string]any{
				"$document": string(text), "$key": key, "$keyBase64": owner["ed25519Base64"], "$mldsa": mldsa,
				"$both": c["requirePostQuantum"],
			}).(map[string]any)
			answer, err := check(a)
			said, _ := json.Marshal(answer)
			yes := err == nil && (strings.Contains(string(said), `"ok":true`) ||
				strings.Contains(strings.ToLower(string(said)), `"allowed":true`))
			if yes != (c["ok"] == true) {
				t.Errorf("%s: %s: %s %v", kind, c["name"], said, err)
			}
			if reason, ok := c["reason"].(string); ok && held["check"].(map[string]any)["reasons"] == true &&
				!strings.Contains(string(said), reason) {
				t.Errorf("%s: %s: %s", kind, c["name"], said)
			}
			count++
		}
	}
	if count < 500 {
		t.Errorf("%d cases", count)
	}
}

// bothKeys is a signer with both keys.
func bothKeys(t *testing.T) *Signer {
	t.Helper()
	identity, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	s := identity.Signer()
	if s.PublicKeyMLDSA() == nil {
		t.Fatal("a new identity has no ML-DSA key")
	}
	return s
}

func TestHelpersSignWithBothKeysAndNeverQuietlyWithOne(t *testing.T) {
	realDefaults(t)
	const agent = "did:web:agent.example"
	now := time.Now().UTC().Truncate(time.Second)
	score := map[string]any{"version": "1.0", "composite": 80, "dimensions": map[string]any{}, "support": map[string]any{}, "count": 1}
	receipt := func(s *Signer, postQuantum *bool) (map[string]any, error) {
		return BuildStateReceipt(s, StateReceiptOptions{
			Agent: agent, InteractionID: "i-1", Action: "pay", Result: "success", Now: now, PostQuantum: postQuantum,
		})
	}
	of := func(check RecordCheck, err error) (bool, error) { return check.Allowed, err }
	helpers := map[string]struct {
		sign  func(s *Signer, postQuantum *bool) (map[string]any, error)
		check func(record map[string]any, s *Signer, checking RecordChecking) (bool, error)
	}{
		"budget": {
			func(s *Signer, postQuantum *bool) (map[string]any, error) {
				return BuildBudgetCredential(s, BudgetCredentialOptions{
					SubjectDID: agent, Currency: "USD", Daily: "100", Now: now, PostQuantum: postQuantum,
				})
			},
			func(record map[string]any, s *Signer, checking RecordChecking) (bool, error) {
				opts := BudgetVerifierOptions{
					PublicKey: s.PublicKeyEd25519(), AgentDID: agent, Store: NewMemoryLimitStore(0), RecordChecking: checking,
				}
				got, err := NewBudgetVerifier(record, opts).CheckPayment("5", PaymentOptions{Currency: "USD", Now: now})
				mandate, mandateErr := VerifyMandateWithinBudget(record, map[string]any{"amount": "5", "currency": "USD"},
					MandateOptions{BudgetPublicKey: s.PublicKeyEd25519(), AgentDID: agent, Now: now, RecordChecking: checking})
				if mandate.Allowed != got.Allowed {
					t.Errorf("the mandate check says %v: %v", mandate, got)
				}
				return got.Allowed, errors.Join(err, mandateErr)
			},
		},
		"receipt": {receipt, func(record map[string]any, s *Signer, checking RecordChecking) (bool, error) {
			ledger := NewReputationLedger(func(string) any { return s.PublicKeyEd25519() }, ScoreOptions{
				MLDSAKeyOf: func(string) any { return checking.MLDSAPublicKey }, RequirePostQuantum: checking.RequirePostQuantum,
			})
			_, refused := ledger.Append(record)
			count, countErr := ledger.Count(agent)
			ok, err := of(VerifyStateReceipt(record, s.PublicKeyEd25519(), checking))
			if (refused == nil) != ok || (count == 1) != ok {
				t.Errorf("the ledger says %v and counts %d, the check says %v", refused, count, ok)
			}
			return ok, errors.Join(err, countErr)
		}},
		"penalty": {
			func(s *Signer, postQuantum *bool) (map[string]any, error) {
				return BuildPenaltyReceipt(s, PenaltyReceiptOptions{
					Agent: agent, InteractionID: "i-1", PenaltyKind: "fraud", Now: now, PostQuantum: postQuantum,
				})
			},
			func(record map[string]any, s *Signer, checking RecordChecking) (bool, error) {
				return of(VerifyPenaltyReceipt(record, s.PublicKeyEd25519(), checking))
			},
		},
		"dispute": {
			func(s *Signer, postQuantum *bool) (map[string]any, error) {
				about, err := receipt(s, postQuantum)
				if err != nil {
					return nil, err
				}
				return BuildDispute(s, about, "it was not paid", now, RecordSigning{postQuantum})
			},
			func(record map[string]any, s *Signer, checking RecordChecking) (bool, error) {
				return of(VerifyDispute(record, s.PublicKeyEd25519(), checking))
			},
		},
		"snapshot": {
			func(s *Signer, postQuantum *bool) (map[string]any, error) {
				return BuildReputationCredential(s, ReputationCredentialOptions{Agent: agent, Score: score, Now: now, PostQuantum: postQuantum})
			},
			func(record map[string]any, s *Signer, checking RecordChecking) (bool, error) {
				ok, err := of(VerifyReputationCredential(record, s.PublicKeyEd25519(), VerifyRecordOptions{At: now, RecordChecking: checking}))
				decision, decisionErr := EvaluateReputation(ReputationValue{
					Snapshot: record, PublicKey: s.PublicKeyEd25519(), RecordChecking: checking,
				}, ReputationPolicy{MinComposite: 10}, agent, now)
				if decision.Allowed != ok {
					t.Errorf("the policy says %v, the check says %v", decision, ok)
				}
				return ok, errors.Join(err, decisionErr)
			},
		},
		"worker epoch": {
			func(s *Signer, postQuantum *bool) (map[string]any, error) {
				return EndWorkerAuthority(s, agent, 1, 300, now, RecordSigning{postQuantum})
			},
			func(record map[string]any, s *Signer, checking RecordChecking) (bool, error) {
				options := AuthorityChecking{RequirePostQuantum: checking.RequirePostQuantum}
				if key, ok := checking.MLDSAPublicKey.(sign.PublicKey); ok {
					options.MLDSAKeys = map[string]sign.PublicKey{s.DID(): key}
				}
				epochs, err := NewAuthorityEpochs(map[string]ed25519.PublicKey{s.DID(): s.PublicKeyEd25519()}, options)
				if err != nil {
					return false, err
				}
				epoch, err := epochs.Publish(record)
				return err == nil && epoch == 2, nil
			},
		},
	}
	full, other := bothKeys(t), bothKeys(t)
	alone, err := New(Config{DID: full.DID(), Ed25519Seed: full.ed25519Private.Seed()})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := NewBackend(full.DID(), full.PublicKeyEd25519(), func([]byte) []byte {
		t.Error("a refused record was signed")
		return nil
	}, 300)
	if err != nil {
		t.Fatal(err)
	}
	for name, h := range helpers {
		record, err := h.sign(full, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		proofs, _ := record["proof"].([]any)
		if len(proofs) != 2 {
			t.Fatalf("%s carries %v", name, record["proof"])
		}
		changed := map[string]any{}
		for member, value := range proofs[1].(map[string]any) {
			changed[member] = value
		}
		value := []byte(changed["proofValue"].(string))
		value[100] = map[bool]byte{true: 'B', false: 'A'}[value[100] == 'A']
		changed["proofValue"] = string(value)
		with := func(proof any) map[string]any {
			out := map[string]any{}
			for member, value := range record {
				out[member] = value
			}
			out["proof"] = proof
			return out
		}
		both := RecordChecking{MLDSAPublicKey: full.PublicKeyMLDSA()}
		for what, c := range map[string]struct {
			record   map[string]any
			checking RecordChecking
			want     bool
		}{
			"both signatures":            {record, both, true},
			"no ML-DSA key":              {record, RecordChecking{}, false},
			"another ML-DSA key":         {record, RecordChecking{MLDSAPublicKey: other.PublicKeyMLDSA()}, false},
			"the second one removed":     {with(proofs[0]), both, false},
			"the first one removed":      {with(proofs[1:]), both, false},
			"the second one changed":     {with([]any{proofs[0], changed}), both, false},
			"one, read with the opt-out": {with(proofs[0]), RecordChecking{RequirePostQuantum: Bool(false)}, true},
		} {
			if ok, err := h.check(c.record, full, c.checking); ok != c.want || err != nil {
				t.Errorf("%s, %s: %v %v", name, what, ok, err)
			}
		}
		if _, err := h.sign(alone, nil); err == nil || !strings.Contains(err.Error(), "--add-post-quantum-key") {
			t.Errorf("%s, no ML-DSA key: %v", name, err)
		}
		if _, err := h.sign(backend, nil); err == nil || !strings.Contains(err.Error(), "PostQuantum: signer.Bool(false)") {
			t.Errorf("%s, a key held elsewhere: %v", name, err)
		}
		one, err := h.sign(alone, Bool(false))
		if err != nil {
			t.Fatalf("%s with the opt-out: %v", name, err)
		}
		if _, isList := one["proof"].([]any); isList {
			t.Errorf("%s with the opt-out carries %v", name, one["proof"])
		}
		if ok, _ := h.check(one, alone, RecordChecking{}); ok {
			t.Errorf("%s with one signature was accepted by default", name)
		}
	}
	// A key that is no ML-DSA key is an error, never read as no key.
	if _, err := VerifyStateReceipt("{}", full.PublicKeyEd25519(), RecordChecking{MLDSAPublicKey: []byte("short"), RequirePostQuantum: Bool(false)}); err == nil {
		t.Error("a wrong ML-DSA key was taken")
	}
	// The governor's requests and grants.
	for what, ask := range map[string]func(s *Signer, options ...RecordSigning) (map[string]any, error){
		"owner request": func(s *Signer, options ...RecordSigning) (map[string]any, error) {
			return SignOwnerRequest(s, "pay", "did:web:governor.example", 300, now, options...)
		},
		"peer grant": func(s *Signer, options ...RecordSigning) (map[string]any, error) {
			return PeerGrant(s, "did:web:peer.example", []string{"data"}, "did:web:governor.example", 300, now, options...)
		},
	} {
		signed, err := ask(full)
		if proofs, _ := signed["proof"].([]any); err != nil || len(proofs) != 2 {
			t.Errorf("%s: %v %v", what, signed["proof"], err)
		}
		if _, err := ask(alone); err == nil || !strings.Contains(err.Error(), "--add-post-quantum-key") {
			t.Errorf("%s with no ML-DSA key: %v", what, err)
		}
		if _, err := ask(alone, RecordSigning{Bool(false)}); err != nil {
			t.Errorf("%s with the opt-out: %v", what, err)
		}
	}
}

func TestRecordsFrom500AreReadWithTheOptOutAlone(t *testing.T) {
	realDefaults(t)
	vector := auditVector(t, "records-5.0.0/vector.json")
	issuer := vector["keys"].(map[string]any)["issuer"].(map[string]any)
	records := vector["records"].(map[string]any)
	key := issuer["ed25519"].(string)
	at := time.Date(2026, 12, 1, 9, 5, 0, 0, time.UTC)
	for name, check := range map[string]func(checking RecordChecking) (bool, error){
		"stateReceipt": func(c RecordChecking) (bool, error) {
			got, err := VerifyStateReceipt(records["stateReceipt"], key, c)
			return got.Allowed, err
		},
		"reputationSnapshot": func(c RecordChecking) (bool, error) {
			got, err := VerifyReputationCredential(records["reputationSnapshot"], key, VerifyRecordOptions{At: at, RecordChecking: c})
			return got.Allowed, err
		},
		"governorDecision": func(c RecordChecking) (bool, error) {
			ok, _, err := VerifyDecisionRecord(records["governorDecision"], issuer["did"].(string), key, c)
			return ok, err
		},
		"budget": func(c RecordChecking) (bool, error) {
			got, err := NewBudgetVerifier(records["budget"], BudgetVerifierOptions{
				PublicKey: key, AgentDID: "did:web:agent.example.com", Store: NewMemoryLimitStore(0), RecordChecking: c,
			}).CheckPayment("5", PaymentOptions{Currency: "USD"})
			return got.Allowed, err
		},
	} {
		if ok, err := check(RecordChecking{RequirePostQuantum: Bool(false)}); !ok || err != nil {
			t.Errorf("%s with the opt-out: %v %v", name, ok, err)
		}
		if ok, _ := check(RecordChecking{}); ok {
			t.Errorf("%s was read by default", name)
		}
	}
}
