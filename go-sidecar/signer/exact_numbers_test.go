package signer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type exactNumbersVector struct {
	PublicKeyB64       string `json:"publicKeyB64"`
	SeedB64            string `json:"seedB64"`
	VerificationMethod string `json:"verificationMethod"`
	Cases              []struct {
		Name      string `json:"name"`
		Document  string `json:"document"`
		Unsigned  string `json:"unsigned"`
		Accepted  bool   `json:"accepted"`
		Message   string `json:"message"`
		ProofOnly bool   `json:"proofOnly"`
		// PlainNumberMessage: Go reads this accepted text into a float64 that
		// it writes as a whole number.
		PlainNumberMessage string `json:"plainNumberMessage"`
	} `json:"cases"`
}

// exactJSON reads a document with every number kept as its text.
func exactJSON(t *testing.T, text string) map[string]any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader([]byte(text)))
	d.UseNumber()
	var out map[string]any
	if err := d.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Whole numbers in a signed document (test-vectors/exact-numbers): signing and
// verifying refuse one outside the 64-bit range, with one message.
func TestASignedDocumentHoldsOnlyExactWholeNumbers(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "exact-numbers", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v exactNumbersVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed, _ := base64.StdEncoding.DecodeString(v.SeedB64)
	public, _ := base64.StdEncoding.DecodeString(v.PublicKeyB64)
	opts := BuildProofOptions{
		PrivateKey:         ed25519.NewKeyFromSeed(seed),
		VerificationMethod: v.VerificationMethod,
		Created:            time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC),
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			ok, verifyErr := VerifyDataIntegrityProof(exactJSON(t, c.Document), public)
			_, buildErr := BuildDataIntegrityProof(exactJSON(t, c.Unsigned), opts)
			if c.Accepted {
				if verifyErr != nil || !ok || buildErr != nil {
					t.Fatalf("got %v, %v, %v", ok, verifyErr, buildErr)
				}
				if c.PlainNumberMessage != "" {
					// Read into a float64, 1e+20 is written back as the whole
					// number: the text is accepted, and that value is refused.
					var plain map[string]any
					if err := json.Unmarshal([]byte(c.Document), &plain); err != nil {
						t.Fatal(err)
					}
					ok, err := VerifyDataIntegrityProof(plain, public)
					if ok || err == nil || err.Error() != c.PlainNumberMessage {
						t.Fatalf("a float64: got %v, %v", ok, err)
					}
				}
				return
			}
			if ok || verifyErr == nil || verifyErr.Error() != c.Message {
				t.Fatalf("verify: got %v, %v", ok, verifyErr)
			}
			if !c.ProofOnly && (buildErr == nil || buildErr.Error() != c.Message) {
				t.Fatalf("build: got %v", buildErr)
			}
			ok, _, err = Verify(exactJSON(t, c.Document), nil, 30)
			if err == nil && ok {
				t.Fatal("Verify accepted it")
			}
			// Read into a float64, the number is rounded. It is still refused,
			// with the digits of that float64.
			var plain, plainUnsigned map[string]any
			if err := json.Unmarshal([]byte(c.Document), &plain); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(c.Unsigned), &plainUnsigned); err != nil {
				t.Fatal(err)
			}
			ok, err = VerifyDataIntegrityProof(plain, public)
			if ok || err == nil || !strings.Contains(err.Error(), outOfRange) {
				t.Fatalf("verify a float64: got %v, %v", ok, err)
			}
			_, err = BuildDataIntegrityProof(plainUnsigned, opts)
			if !c.ProofOnly && (err == nil || !strings.Contains(err.Error(), outOfRange)) {
				t.Fatalf("build a float64: got %v", err)
			}
		})
	}
}

const outOfRange = "is outside the 64-bit range, so it has no exact JSON reading"

// A float64 keeps no difference between 1e+21 and the whole number it stands
// for, so a whole float64 outside the 64-bit range is refused, and a big.Int is
// read as the whole number it is written as.
func TestGoNumbersInASignedDocument(t *testing.T) {
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	opts := BuildProofOptions{PrivateKey: private, VerificationMethod: "did:web:a.example#key-1"}
	wide, _ := new(big.Int).SetString("100000000000000000001", 10)
	type amount struct{ N float64 }
	for _, n := range []any{
		wide, 1e20, json.Number("18446744073709551616"), -1e19, 1e21, 1.5e300, float32(1e30),
		[]float64{1, 1e25}, amount{N: 1e22}, &amount{N: -1e22},
	} {
		_, err := BuildDataIntegrityProof(map[string]any{"n": n}, opts)
		if err == nil || !strings.Contains(err.Error(), outOfRange) {
			t.Fatalf("%v: got %v", n, err)
		}
	}
	for n, want := range map[float64]string{1e21: "1000000000000000000000", 1 << 64: "18446744073709552000"} {
		_, err := BuildDataIntegrityProof(map[string]any{"n": n}, opts)
		if err == nil || err.Error() != "the whole number "+want+" "+outOfRange {
			t.Fatalf("%v: got %v", n, err)
		}
	}
	for _, n := range []any{uint64(1<<64 - 1), int64(-1 << 63), 1.5, 1.5e-300, json.Number("1e+20")} {
		doc := map[string]any{"n": n}
		proof, err := BuildDataIntegrityProof(doc, opts)
		if err != nil {
			t.Fatalf("%v: %v", n, err)
		}
		doc["proof"] = proofToMap(proof)
		if ok, err := VerifyDataIntegrityProof(doc, private.Public().(ed25519.PublicKey)); !ok || err != nil {
			t.Fatalf("%v: got %v, %v", n, ok, err)
		}
	}
}

// floatRead reads JSON text the way json.Unmarshal does: every number into a
// float64, so a long amount keeps only its rounded value.
func floatRead(t *testing.T, text string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// editedAmount writes a signed record holding the float 1e+21, puts the
// 22-digit whole number 1000000000000000000007 in its place, and reads the
// result back with json.Unmarshal. Both numbers are the same float64.
func editedAmount(t *testing.T, record map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("1e+21")) {
		t.Fatalf("the record holds no 1e+21: %s", b)
	}
	return floatRead(t, strings.ReplaceAll(string(b), "1e+21", "1000000000000000000007"))
}

// A document read with json.Unmarshal holds a long amount as a float64, which
// keeps no difference between 1e+21 and the whole number it stands for. Every
// call that signs or verifies such a document refuses a whole float64 outside
// the 64-bit range, with the core's message, as the proof calls do.
func TestAFloatReadDocumentIsRefusedWhereverItIsSignedOrVerified(t *testing.T) {
	wide := `{"action":"pay","target":"bank","resource":"bank/acct/1","amount":1000000000000000000001}`
	refused := func(t *testing.T, what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), outOfRange) {
			t.Fatalf("%s: got %v", what, err)
		}
	}

	t.Run("Sign", func(t *testing.T) {
		s := didKeySigner(t)
		intent := floatRead(t, wide)
		_, err := s.Sign(SignOptions{Intent: intent})
		refused(t, "Sign", err)
		refused(t, "CheckSignOptions", s.CheckSignOptions(SignOptions{Intent: intent}))
		_, err = BuildVouchCredential(BuildVouchCredentialOptions{IssuerDID: s.DID(), Intent: intent})
		refused(t, "BuildVouchCredential", err)
		// The same amount read with UseNumber is refused by the core, with
		// its own digits.
		_, err = s.Sign(SignOptions{Intent: exactJSON(t, wide)})
		refused(t, "Sign with UseNumber", err)
	})

	t.Run("Verify", func(t *testing.T) {
		s := didKeySigner(t)
		intent := validIntent()
		intent["amount"] = json.Number("1e+21")
		cred, err := s.Sign(SignOptions{Intent: intent})
		if err != nil {
			t.Fatal(err)
		}
		// Read with UseNumber, the record keeps 1e+21 as written.
		if ok, _, err := Verify(exactJSON(t, string(mustJSON(t, cred))), s.PublicKeyEd25519(), 30); !ok || err != nil {
			t.Fatalf("the signed record: %v, %v", ok, err)
		}
		edited := editedAmount(t, cred)
		ok, _, err := Verify(edited, s.PublicKeyEd25519(), 30)
		if ok || err != nil {
			t.Fatalf("Verify of the edited record: %v, %v", ok, err)
		}
		ok, _, err = Verify(edited, nil, 30)
		if ok {
			t.Fatalf("Verify of the edited record with no key: %v, %v", ok, err)
		}
	})

	t.Run("reasoned action", func(t *testing.T) {
		priv, pub := testKey(t)
		level := 1
		_, err := BuildJustification(floatRead(t, wide), testAnchors(t), &level)
		refused(t, "BuildJustification", err)
		intent := testIntent()
		intent["amount"] = json.Number("1e+21")
		just, err := BuildJustification(intent, testAnchors(t), &level)
		if err != nil {
			t.Fatal(err)
		}
		at := "2026-08-02T10:00:20Z"
		_, err = SignReasonedAction(priv, testAgentDID, testAgentDID+"#key-1", floatRead(t, `{"action":"transfer_funds","target":"account:9911","resource":"/v1/xfer","amount":1e21}`), just, at, "urn:uuid:test", SignReasonedActionOptions{IncludeReasoning: true})
		refused(t, "SignReasonedAction", err)
		cred, err := SignReasonedAction(priv, testAgentDID, testAgentDID+"#key-1", intent, just, at, "urn:uuid:test", SignReasonedActionOptions{IncludeReasoning: true})
		if err != nil {
			t.Fatal(err)
		}
		if reason, err := CheckReasonedActionAt(exactJSON(t, string(mustJSON(t, cred))), pub, nil, false, at, 30, RecordCheckOptions{}); reason != "" || err != nil {
			t.Fatalf("the signed record: %q, %v", reason, err)
		}
		_, err = CheckReasonedActionAt(editedAmount(t, cred), pub, nil, false, at, 30, RecordCheckOptions{})
		refused(t, "CheckReasonedActionAt", err)
	})

	t.Run("status list", func(t *testing.T) {
		status := map[string]any{"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "0", "statusListCredential": "https://example.com/list", "n": 1e21}
		list := map[string]any{"type": []any{"VerifiableCredential", "BitstringStatusListCredential"}}
		_, err := VerifyStatus(status, list)
		refused(t, "VerifyStatus (entry)", err)
		delete(status, "n")
		list["n"] = 1e21
		_, err = VerifyStatus(status, list)
		refused(t, "VerifyStatus (list)", err)
	})

	t.Run("grant digest keeps the bytes Go writes", func(t *testing.T) {
		if _, err := GrantDigest(map[string]any{"n": 1e21}); err != nil {
			t.Fatalf("GrantDigest: %v", err)
		}
	})
}

// A status list read with json.Unmarshal that holds a whole float outside the
// 64-bit range counts as not fetched, in Verify and in VerifyDelegatedChain,
// as VerifyStatus and the TypeScript verifier refuse it.
func TestAFloatReadStatusListCountsAsNotFetched(t *testing.T) {
	// listWith signs the list with an extra member n: 1e+21 and gives it
	// read with UseNumber (kept exact), read with json.Unmarshal, and read
	// with json.Unmarshal after n was edited past what a float64 keeps.
	listWith := func(t *testing.T, holder *Signer, lst *StatusList) (exact, plain, edited map[string]any) {
		t.Helper()
		cred, err := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: holder.DID(), StatusList: lst})
		if err != nil {
			t.Fatal(err)
		}
		cred["n"] = json.Number("1e+21")
		signed, err := holder.AttachProof(cred)
		if err != nil {
			t.Fatal(err)
		}
		text := string(mustJSON(t, signed))
		return exactJSON(t, text), floatRead(t, text), floatRead(t, strings.ReplaceAll(text, "1e+21", "1000000000000000000007"))
	}
	serve := func(list map[string]any) StatusListFetcher {
		return func(string) (map[string]any, error) { return list, nil }
	}

	t.Run("Verify", func(t *testing.T) {
		s := didKeySigner(t)
		lst, _ := NewStatusList("https://issuer.example/status/1", StatusPurposeRevocation, 0)
		idx, _ := lst.AllocateIndex()
		entry, _ := BuildStatusListEntry(BuildStatusListEntryOptions{StatusListCredential: lst.StatusListID(), StatusListIndex: idx})
		cred, err := s.Sign(SignOptions{Intent: validIntent(), CredentialStatus: entry})
		if err != nil {
			t.Fatal(err)
		}
		exact, plain, edited := listWith(t, s, lst)
		if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithStatusFetcher(serve(exact)), WithoutReplayStore()); !ok || err != nil {
			t.Fatalf("the list kept exact: %v %v", ok, err)
		}
		for name, list := range map[string]map[string]any{"read": plain, "edited": edited} {
			if ok, _, _ := VerifyWith(cred, WithoutPinnedDidKey(), WithStatusFetcher(serve(list)), WithoutReplayStore()); ok {
				t.Fatalf("a float-read list (%s) was trusted", name)
			}
		}
	})

	t.Run("VerifyDelegatedChain", func(t *testing.T) {
		p := newFlatParties(t)
		held := newHeldList(t, p.a, "https://a.example/status/1", StatusPurposeRevocation)
		creds := statusChain(t, p, nil, held.entry)
		exact, plain, edited := listWith(t, p.a, held.list)
		opts := func(list map[string]any) VerifyDelegatedChainOptions {
			return VerifyDelegatedChainOptions{TrustedRoot: fleetRoots(p.root), StatusFetcher: serve(list), WithoutReplay: true}
		}
		wantFleet(t, VerifyDelegatedChain(creds, opts(exact)), "")
		wantFleet(t, VerifyDelegatedChain(creds, opts(plain)), "credential 1 failed verification")
		wantFleet(t, VerifyDelegatedChain(creds, opts(edited)), "credential 1 failed verification")
	})
}

// The answer on a live pass's authority fields reads only those fields, so a
// wide float elsewhere in the subject does not hide their problem. The
// record itself is still not read from such a live pass.
func TestAWideFloatDoesNotHideAnAuthorityProblem(t *testing.T) {
	const problem = "the authority fields must be all present or all absent"
	// Three of the four fields.
	subject := map[string]any{"authorityEpoch": 1.0, "authorityStatus": "active", "authorityIssuer": "did:web:x"}
	if got := LivePassAuthorityProblem(subject); got != problem {
		t.Fatalf("without the float: %q", got)
	}
	subject["other"] = 1e21
	if got := LivePassAuthorityProblem(subject); got != problem {
		t.Fatalf("with the float: %q", got)
	}
	good := fullAuthority("uEiCz45BPZlHi8r-QKCcK_ioMl9mMNbbVdY2lhmvY1s4FjA")
	good["other"] = 1e21
	if got := LivePassAuthorityProblem(good); got != "" {
		t.Fatalf("well formed: %q", got)
	}
	if a := LivePassAuthorityOf(map[string]any{"credentialSubject": good}); a != nil {
		t.Fatalf("a record read from a live pass with no exact reading: %+v", a)
	}
	delete(good, "other")
	if a := LivePassAuthorityOf(map[string]any{"credentialSubject": good}); a == nil || a.Epoch != 5 {
		t.Fatalf("the record: %+v", a)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// With the text at hand, the core reads every number from the text, so a
// credential that holds 1e+21 as written keeps verifying, and the edited one
// is refused by the core.
func TestTheTextDecidesWhenItIsGiven(t *testing.T) {
	s := didKeySigner(t)
	intent := validIntent()
	intent["amount"] = json.Number("1e+21")
	cred, err := s.Sign(SignOptions{Intent: intent})
	if err != nil {
		t.Fatal(err)
	}
	text := mustJSON(t, cred)
	ok, _, err := VerifyWith(floatRead(t, string(text)), WithPublicKey(s.PublicKeyEd25519()), WithCredentialText(text), WithoutReplayStore())
	if !ok || err != nil {
		t.Fatalf("the signed text: %v, %v", ok, err)
	}
	edited := []byte(strings.ReplaceAll(string(text), "1e+21", "1000000000000000000007"))
	ok, _, err = VerifyWith(floatRead(t, string(edited)), WithPublicKey(s.PublicKeyEd25519()), WithCredentialText(edited), WithoutReplayStore())
	if ok {
		t.Fatalf("the edited text: %v, %v", ok, err)
	}
}
