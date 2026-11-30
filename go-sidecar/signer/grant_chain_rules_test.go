package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
)

// Grant chain rules at every edge: the verified credential's own binding
// fields, fleet chains that carry embedded chains, what the signer checks
// before it signs under a grant chain, and the link-field pre-filter that
// runs before any key is looked up. Mirrors tests/test_grant_chain_rules.py.
//
// Adversarial by default: sub-grants spliced in from another root, older
// nested sub-grants presented where a root grant belongs, actions that embed
// another chain, binding fields of the wrong type, intermediate grants broader
// than the grant above them, lying embedded links, and shared objects.

// rawCred is a credential by s with the credentialSubject fields given,
// signed by hand, bypassing every check the signer makes (what a careless or
// hostile signer could mint).
func rawCred(t *testing.T, s *Signer, intent map[string]any, validSeconds int, fields map[string]any) map[string]any {
	t.Helper()
	cred, err := BuildVouchCredential(BuildVouchCredentialOptions{IssuerDID: s.DID(), Intent: intent, ValidSeconds: validSeconds})
	if err != nil {
		t.Fatal(err)
	}
	subject := cred["credentialSubject"].(map[string]any)
	for k, v := range fields {
		subject[k] = v
	}
	if _, err := s.AttachProof(cred); err != nil {
		t.Fatal(err)
	}
	return cred
}

// nestedGrant is an older nested sub-grant by s that embeds the chain above
// it. It is made after its parent, so its window is shorter to stay inside it.
func nestedGrant(t *testing.T, s *Signer, parent map[string]any, intent map[string]any, validSeconds int) map[string]any {
	t.Helper()
	return rawCred(t, s, intent, validSeconds, map[string]any{"delegationChain": linkList(nestedChain(s, parent, intent))})
}

// rulesChain is root -> a -> b through the signer, and the same delegation
// under root2.
type rulesChain struct{ g1, g2, g1b, g2b map[string]any }

func newRulesChain(t *testing.T, p flatParties) rulesChain {
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g2 := mustSign(t, p.a, SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: g1, ValidSeconds: 3600})
	g1b := mustSign(t, p.root2, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g2b := mustSign(t, p.a, SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: g1b, ValidSeconds: 3600})
	return rulesChain{g1, g2, g1b, g2b}
}

// everyPath verifies cred on every Go verifier path, as built and off the
// wire: the chain reason of VerifyDelegationChain, and whether VerifyWith
// (with the holder's key, and with the key read from its did:key),
// VerifyCredential and Verify accept it. It is for credentials refused by
// their own shape, or accepted: a refusal comes with no error on every path,
// and an accepted credential that carries a chain is refused by the entry
// points that take no trusted roots with ErrChainRootsRequired.
func everyPath(t *testing.T, cred map[string]any, holder *Signer, roots []string) (string, bool) {
	t.Helper()
	reason := VerifyDelegationChain(cred, nowISO(), 30, nil, roots)
	accepted := false
	for form, c := range map[string]map[string]any{"built": cred, "wire": jsonRoundTrip(t, cred)} {
		if got := VerifyDelegationChain(c, nowISO(), 30, nil, roots); got != reason {
			t.Fatalf("%s: chain verdict %q, built %q", form, got, reason)
		}
		key := holder.PublicKeyEd25519()
		ok, _, err := VerifyWith(c, WithPublicKey(key), WithTrustedRoots(roots...), WithoutReplayStore())
		if err != nil {
			t.Fatalf("%s: VerifyWith: %v", form, err)
		}
		accepted = ok
		paths := map[string]func() (bool, *CredentialPassport, error){
			"VerifyWith (did:key, no key)": func() (bool, *CredentialPassport, error) {
				return VerifyWith(c, WithTrustedRoots(roots...), WithoutReplayStore())
			},
			"VerifyCredential": func() (bool, *CredentialPassport, error) {
				return VerifyCredential(c, key, nowISO(), 30)
			},
			"Verify": func() (bool, *CredentialPassport, error) { return Verify(c, nil, 30) },
		}
		for name, path := range paths {
			got, _, err := path()
			chainCarried := chainIsPresent(subjectOf(c))
			if !ok {
				// Refused: never an error, roots or no roots.
				if got || err != nil {
					t.Fatalf("%s: %s = %v, %v; VerifyWith refused it", form, name, got, err)
				}
				continue
			}
			if chainCarried && name != "VerifyWith (did:key, no key)" {
				// The older entry points take no trusted roots.
				if !errors.Is(err, ErrChainRootsRequired) {
					t.Fatalf("%s: %s err = %v, want ErrChainRootsRequired", form, name, err)
				}
				continue
			}
			if !got || err != nil {
				t.Fatalf("%s: %s = %v, %v; VerifyWith accepted it", form, name, got, err)
			}
		}
	}
	if accepted != (reason == "") {
		t.Fatalf("full verify = %v, chain reason %q", accepted, reason)
	}
	return reason, accepted
}

// ---------------------------------------------------------------------------
// The verified credential's own binding fields
// ---------------------------------------------------------------------------

func TestACredentialWithAChainAndADigestIsMalformedEverywhere(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	links := linkList(chainLinksFor(t, []map[string]any{c.g1, c.g2}))
	for name, digest := range map[string]any{"wrong_digest": mustDigest(t, c.g1b), "digest_null": nil} {
		t.Run(name, func(t *testing.T) {
			cred := rawCred(t, p.b, readIntent(nil), 600, map[string]any{"delegationChain": links, ParentGrantDigestField: digest})
			if reason, _ := everyPath(t, cred, p.b, []string{p.root.DID()}); reason != ReasonMalformedDelegation {
				t.Fatalf("got %q", reason)
			}
			// Malformed before the roots are asked for.
			ok, _, err := VerifyWith(cred, WithPublicKey(p.b.PublicKeyEd25519()), WithoutReplayStore())
			if ok || err != nil {
				t.Fatalf("without roots: %v, %v", ok, err)
			}
		})
	}
}

func TestABareGrantWithABadBindingFieldIsMalformedEverywhere(t *testing.T) {
	p := newFlatParties(t)
	for name, fields := range map[string]map[string]any{
		"digest_null":   {ParentGrantDigestField: nil},
		"digest_number": {ParentGrantDigestField: 5},
		"digest_list":   {ParentGrantDigestField: []any{"u"}},
		"digest_object": {ParentGrantDigestField: map[string]any{}},
		"digest_number_json": {
			ParentGrantDigestField: json.Number("5"),
		},
		"chain_null": {"delegationChain": nil},
	} {
		t.Run(name, func(t *testing.T) {
			grant := rawCred(t, p.a, grantTo(p.b.DID(), nil), 3600, fields)
			if reason, _ := everyPath(t, grant, p.a, []string{p.root.DID()}); reason != ReasonMalformedDelegation {
				t.Fatalf("got %q", reason)
			}
		})
	}
}

func TestASubGrantAloneVerifiesAndItsPassportNamesTheParent(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	if reason, ok := everyPath(t, c.g2, p.a, []string{p.root.DID()}); reason != "" || !ok {
		t.Fatalf("refused: %q", reason)
	}
	ok, passport, err := VerifyWith(c.g2, WithoutReplayStore())
	if !ok || err != nil {
		t.Fatalf("verify: %v, %v", ok, err)
	}
	if passport.ParentGrantDigest != mustDigest(t, c.g1) {
		t.Fatalf("passport digest %q", passport.ParentGrantDigest)
	}
	out, err := json.Marshal(passport)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(out, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["parentGrantDigest"] != mustDigest(t, c.g1) {
		t.Fatalf("passport JSON %s", out)
	}
	// Not a sub-grant: a root grant, and a credential with a chain.
	_, rootPassport, err := VerifyWith(c.g1, WithoutReplayStore())
	if err != nil || rootPassport.ParentGrantDigest != "" {
		t.Fatalf("root grant: %v, %q", err, rootPassport.ParentGrantDigest)
	}
	if out, _ := json.Marshal(rootPassport); strings.Contains(string(out), "parentGrantDigest") {
		t.Fatalf("a root grant's passport names a parent: %s", out)
	}
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: mustGrantChain(t, []map[string]any{c.g1}, c.g2)})
	ok, leafPassport, err := VerifyWith(leaf, WithTrustedRoots(p.root.DID()), WithoutReplayStore())
	if !ok || err != nil || leafPassport.ParentGrantDigest != "" {
		t.Fatalf("leaf: %v, %v", ok, err)
	}
	if SubGrantNote != "This is a sub-grant: verify it with its grant chain." {
		t.Fatalf("note %q", SubGrantNote)
	}
}

// ---------------------------------------------------------------------------
// Fleet chains with embedded chains
// ---------------------------------------------------------------------------

func fleetRoots(signers ...*Signer) map[string][]byte {
	out := make(map[string][]byte, len(signers))
	for _, s := range signers {
		out[s.DID()] = s.PublicKeyEd25519()
	}
	return out
}

func fleetOf(creds []map[string]any, roots map[string][]byte) FleetResult {
	return VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{TrustedRoots: roots, WithoutReplay: true})
}

func TestFleetRefusesANestedSubGrantFromAnotherRoot(t *testing.T) {
	// a holds grants from two trusted roots. Its older nested sub-grant made
	// under root2's grant cannot follow root's grant.
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	nestedB := nestedGrant(t, p.a, c.g1b, grantTo(p.b.DID(), nil), 1800)
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ValidSeconds: 300})
	roots := fleetRoots(p.root, p.root2)
	creds := []map[string]any{c.g1, nestedB, leaf}
	if r := fleetOf(creds, roots); r.OK || r.Reason != "credential 1: delegation_parent_mismatch" {
		t.Fatalf("got %v %q", r.OK, r.Reason)
	}
	if i, code := presentedChainProblem(creds); i != 1 || code != ReasonParentMismatch {
		t.Fatalf("got (%d, %q)", i, code)
	}
	// Presented under the grant it was made under, it is fine.
	if r := fleetOf([]map[string]any{c.g1b, nestedB, leaf}, roots); !r.OK {
		t.Fatalf("refused: %s", r.Reason)
	}
}

func TestFleetRefusesANestedSubGrantAsCredential0(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	nested := nestedGrant(t, p.a, c.g1, grantTo(p.b.DID(), nil), 1800)
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ValidSeconds: 300})
	roots := fleetRoots(p.root, p.a)
	if r := fleetOf([]map[string]any{nested, leaf}, roots); r.Reason != "credential 0: delegation_parent_mismatch" {
		t.Fatalf("got %q", r.Reason)
	}
	if r := fleetOf([]map[string]any{c.g2, leaf}, roots); r.Reason != "credential 0: delegation_parent_mismatch" {
		t.Fatalf("flat: got %q", r.Reason)
	}
}

func TestFleetRefusesAnActionThatEmbedsAnotherChain(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	roots := fleetRoots(p.root, p.root2)
	elsewhere := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: mustGrantChain(t, []map[string]any{c.g1b}, c.g2b), ValidSeconds: 300})
	if r := fleetOf([]map[string]any{c.g1, c.g2, elsewhere}, roots); r.Reason != "credential 2: delegation_parent_mismatch" {
		t.Fatalf("got %q", r.Reason)
	}
	here := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: mustGrantChain(t, []map[string]any{c.g1}, c.g2), ValidSeconds: 300})
	if r := fleetOf([]map[string]any{c.g1, c.g2, here}, roots); !r.OK {
		t.Fatalf("refused: %s", r.Reason)
	}
}

func TestFleetRefusesBindingFieldsOfTheWrongShape(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ValidSeconds: 300})
	for name, fields := range map[string]map[string]any{
		"digest_and_chain": {
			ParentGrantDigestField: mustDigest(t, c.g1),
			"delegationChain":      linkList(nestedChain(p.a, c.g1, grantTo(p.b.DID(), nil))),
		},
		"chain_null":   {"delegationChain": nil},
		"chain_object": {"delegationChain": map[string]any{}},
		"digest_null":  {ParentGrantDigestField: nil},
	} {
		t.Run(name, func(t *testing.T) {
			sub := rawCred(t, p.a, grantTo(p.b.DID(), nil), 3600, fields)
			if r := fleetOf([]map[string]any{c.g1, sub, leaf}, fleetRoots(p.root)); r.Reason != "credential 1: malformed_delegation" {
				t.Fatalf("got %q", r.Reason)
			}
		})
	}
}

func TestFleetAcceptsOlderNestedChainsAndMixedChains(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	g2n := nestedGrant(t, p.a, c.g1, grantTo(p.b.DID(), nil), 1800)
	g3n := nestedGrant(t, p.b, g2n, grantTo(p.c.DID(), nil), 900)
	leaf := mustSign(t, p.c, SignOptions{Intent: readIntent(nil), ValidSeconds: 300})
	roots := fleetRoots(p.root)
	if r := fleetOf([]map[string]any{c.g1, g2n, g3n, leaf}, roots); !r.OK {
		t.Fatalf("nested: %s", r.Reason)
	}
	// A nested action at the end, then a flat sub-grant after a nested one.
	nestedLeaf := nestedGrant(t, p.c, g3n, readIntent(nil), 300)
	if r := fleetOf([]map[string]any{c.g1, g2n, g3n, nestedLeaf}, roots); !r.OK {
		t.Fatalf("nested action: %s", r.Reason)
	}
	g3 := mustSign(t, p.b, SignOptions{Intent: grantTo(p.c.DID(), nil), ParentCredential: g2n, ValidSeconds: 900})
	if r := fleetOf([]map[string]any{c.g1, g2n, g3, leaf}, roots); !r.OK {
		t.Fatalf("mixed: %s", r.Reason)
	}
	// The same nested sub-grant one place later does not follow on.
	if r := fleetOf([]map[string]any{c.g1, g2n, g2n, g3n, leaf}, roots); r.Reason != "credential 2: delegation_parent_mismatch" {
		t.Fatalf("got %q", r.Reason)
	}
}

func TestTheLastEmbeddedLinkMustCarryThePreviousCredential(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	fresh := func() []any {
		return jsonRoundTrip(t, map[string]any{"l": linkList(nestedChain(p.a, c.g1, grantTo(p.b.DID(), nil)))})["l"].([]any)
	}
	noGrant := fresh()
	delete(noGrant[len(noGrant)-1].(map[string]any), "parentCredential")
	notAnObject := fresh()
	text, _ := json.Marshal(c.g1)
	notAnObject[len(notAnObject)-1].(map[string]any)["parentCredential"] = string(text)
	notALink := fresh()
	notALink[len(notALink)-1] = "link"
	for name, embedded := range map[string][]any{"no_grant": noGrant, "not_an_object": notAnObject, "not_a_link": notALink} {
		sub := map[string]any{"issuer": p.a.DID(), "credentialSubject": map[string]any{"delegationChain": embedded}}
		if i, code := presentedChainProblem([]map[string]any{c.g1, sub}); i != 1 || code != ReasonParentMismatch {
			t.Fatalf("%s: got (%d, %q)", name, i, code)
		}
	}
	// A grant with no JCS form is malformed, wherever it sits.
	bad := fresh()
	pcSubject(bad[len(bad)-1].(map[string]any))["intent"].(map[string]any)["x"] = math.NaN()
	sub := map[string]any{"issuer": p.a.DID(), "credentialSubject": map[string]any{"delegationChain": bad}}
	if i, code := presentedChainProblem([]map[string]any{c.g1, sub}); i != 1 || code != ReasonMalformedDelegation {
		t.Fatalf("NaN in the last grant: got (%d, %q)", i, code)
	}
	nanRoot := jsonRoundTrip(t, c.g1)
	nanRoot["x"] = math.NaN()
	sub = map[string]any{"credentialSubject": map[string]any{ParentGrantDigestField: mustDigest(t, c.g1)}}
	if i, code := presentedChainProblem([]map[string]any{nanRoot, sub}); i != 1 || code != ReasonMalformedDelegation {
		t.Fatalf("NaN in the root: got (%d, %q)", i, code)
	}
	// The same NaN root before a nested sub-grant: malformed too.
	sub = map[string]any{"credentialSubject": map[string]any{"delegationChain": fresh()}}
	if i, code := presentedChainProblem([]map[string]any{nanRoot, sub}); i != 1 || code != ReasonMalformedDelegation {
		t.Fatalf("NaN root, nested sub-grant: got (%d, %q)", i, code)
	}
}

func TestFleetRefusesACredentialThatIsNotAJSONObject(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ValidSeconds: 300})
	for position := 0; position < 3; position++ {
		creds := []map[string]any{c.g1, c.g2, leaf}
		creds[position] = nil
		r := fleetOf(creds, fleetRoots(p.root))
		if want := fmt.Sprintf("credential %d is not a JSON object", position); r.OK || r.Reason != want {
			t.Fatalf("position %d: got %q, want %q", position, r.Reason, want)
		}
		if i, code := presentedChainProblem(creds); i != position || code != ReasonMalformedDelegation {
			t.Fatalf("position %d: got (%d, %q)", position, i, code)
		}
	}
	// A null read off the wire is a nil map.
	wire, err := json.Marshal([]any{c.g1, nil, leaf})
	if err != nil {
		t.Fatal(err)
	}
	var creds []map[string]any
	if err := json.Unmarshal(wire, &creds); err != nil {
		t.Fatal(err)
	}
	if r := fleetOf(creds, fleetRoots(p.root)); r.Reason != "credential 1 is not a JSON object" {
		t.Fatalf("wire null: got %q", r.Reason)
	}
	// The whole chain off the wire verifies.
	wire, _ = json.Marshal([]any{c.g1, c.g2, mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ValidSeconds: 300})})
	if err := json.Unmarshal(wire, &creds); err != nil {
		t.Fatal(err)
	}
	if r := fleetOf(creds, fleetRoots(p.root)); !r.OK {
		t.Fatalf("wire chain: %s", r.Reason)
	}
}

func TestAFleetBindingRefusalVerifiesNothingAndLooksUpNoKey(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	calls := 0
	saved := fleetVerifyCredential
	fleetVerifyCredential = func(map[string]any, []byte, string, int64, map[string]ed25519.PublicKey, []string) (bool, *CredentialPassport, error) {
		calls++
		return false, nil, errors.New("a credential was verified or a key looked up")
	}
	defer func() { fleetVerifyCredential = saved }()
	revoked := func(string) bool {
		calls++
		return false
	}
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ValidSeconds: 300})
	nestedB := nestedGrant(t, p.a, c.g1b, grantTo(p.b.DID(), nil), 1800)
	elsewhere := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: mustGrantChain(t, []map[string]any{c.g1b}, c.g2b), ValidSeconds: 300})
	both := rawCred(t, p.a, grantTo(p.b.DID(), nil), 3600, map[string]any{
		ParentGrantDigestField: mustDigest(t, c.g1),
		"delegationChain":      linkList(nestedChain(p.a, c.g1, grantTo(p.b.DID(), nil))),
	})
	for _, tc := range []struct {
		name   string
		creds  []map[string]any
		reason string
	}{
		{"nested_from_another_root", []map[string]any{c.g1, nestedB, leaf}, "credential 1: delegation_parent_mismatch"},
		{"nested_first", []map[string]any{nestedB, leaf}, "credential 0: delegation_parent_mismatch"},
		{"leaf_embeds_another_chain", []map[string]any{c.g1, c.g2, elsewhere}, "credential 2: delegation_parent_mismatch"},
		{"digest_and_chain", []map[string]any{c.g1, both, leaf}, "credential 1: malformed_delegation"},
		{"not_an_object", []map[string]any{c.g1, nil, leaf}, "credential 1 is not a JSON object"},
	} {
		r := VerifyDelegatedChain(tc.creds, VerifyDelegatedChainOptions{
			TrustedRoots: fleetRoots(p.root, p.root2), Revoked: revoked, WithoutReplay: true,
		})
		if r.Reason != tc.reason {
			t.Fatalf("%s: got %q, want %q", tc.name, r.Reason, tc.reason)
		}
		if calls != 0 {
			t.Fatalf("%s: %d credentials verified or keys looked up", tc.name, calls)
		}
	}
	// The seam is the one the fleet uses: a bound chain reaches it.
	VerifyDelegatedChain([]map[string]any{c.g1, c.g2, leaf}, VerifyDelegatedChainOptions{TrustedRoots: fleetRoots(p.root), WithoutReplay: true})
	if calls == 0 {
		t.Fatal("a bound chain verified no credential")
	}
}

// ---------------------------------------------------------------------------
// The link-field pre-filter runs before any key is looked up (M-1)
// ---------------------------------------------------------------------------

func TestVerifyWithRefusesAChainFromItsLinkFieldsBeforeAnyKeyLookup(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	looked := 0
	resolver := func(string) (ed25519.PublicKey, error) {
		looked++
		return nil, errors.New("a key was looked up")
	}
	spliced := forge(t, p.b, chainLinksFor(t, []map[string]any{c.g1, c.g2b}))
	broken := chainLinksFor(t, []map[string]any{c.g1, c.g2})
	broken[1]["issuer"] = p.mallory.DID()
	unbound := chainLinksFor(t, []map[string]any{c.g1, c.g2})
	pcSubject(unbound[1])[ParentGrantDigestField] = "u" + strings.Repeat("A", 46)
	for _, tc := range []struct {
		name  string
		cred  map[string]any
		roots []string
	}{
		{"spliced", spliced, []string{p.root.DID()}},
		{"not_continuous", forge(t, p.b, broken), []string{p.root.DID()}},
		{"untrusted_start", forge(t, p.b, chainLinksFor(t, []map[string]any{c.g1, c.g2})), []string{p.root2.DID()}},
		{"digest_unbound", forge(t, p.b, unbound), []string{p.root.DID()}},
		{"link_not_an_object", rawCred(t, p.b, readIntent(nil), 300, map[string]any{"delegationChain": []any{"link"}}), []string{p.root.DID()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			looked = 0
			// No key is supplied, so the verifier would look one up for the
			// leaf too; the chain is refused first.
			ok, _, err := VerifyWith(tc.cred, WithTrustedRoots(tc.roots...), WithKeyResolver(resolver), WithoutReplayStore())
			if ok || err != nil {
				t.Fatalf("verify = %v, %v", ok, err)
			}
			if looked != 0 {
				t.Fatalf("%d keys were looked up", looked)
			}
			now, _ := parseISO8601(nowISO())
			if reason, _ := verifyDelegationChainCfg(tc.cred, chainConfig{now: now, skew: 30, rootDIDs: tc.roots, keyResolver: resolver}); reason == "" {
				t.Fatal("the chain check accepted it")
			}
			if looked != 0 {
				t.Fatalf("chain check: %d keys were looked up", looked)
			}
		})
	}
	// A bound chain does reach the resolver (it falls back to did:key), so
	// the counter counts.
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: mustGrantChain(t, []map[string]any{c.g1}, c.g2)})
	looked = 0
	if ok, _, err := VerifyWith(leaf, WithTrustedRoots(p.root.DID()), WithKeyResolver(resolver), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("bound chain: %v, %v", ok, err)
	}
	if looked == 0 {
		t.Fatal("a bound chain looked up no key")
	}
}

func TestVerifyWithAsksForRootsBeforeAKey(t *testing.T) {
	// A did:web credential that carries a chain: the missing roots are
	// reported before the missing key, as in the Python reference.
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	leaf := jsonRoundTrip(t, mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: mustGrantChain(t, []map[string]any{c.g1}, c.g2)}))
	leaf["issuer"] = "did:web:agent.example"
	if _, _, err := VerifyWith(leaf, WithoutReplayStore()); !errors.Is(err, ErrChainRootsRequired) {
		t.Fatalf("err = %v, want ErrChainRootsRequired", err)
	}
	plain := jsonRoundTrip(t, mustSign(t, p.b, SignOptions{Intent: readIntent(nil)}))
	plain["issuer"] = "did:web:agent.example"
	if _, _, err := VerifyWith(plain, WithoutReplayStore()); !errors.Is(err, ErrNoVerificationKey) {
		t.Fatalf("err = %v, want ErrNoVerificationKey", err)
	}
}

// ---------------------------------------------------------------------------
// What the signer checks before it signs under a grant chain
// ---------------------------------------------------------------------------

const broaderPrefix = "Delegation refused: a grant in the grant chain is broader than the grant before it on "

func wantErrExactly(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

func TestTheSignerRefusesAnIntermediateGrantBroaderThanTheRoot(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	broad := rawCred(t, p.a, grantTo(p.b.DID(), map[string]any{"action": []any{"read", "write"}}), 3600,
		map[string]any{ParentGrantDigestField: mustDigest(t, c.g1)})
	_, err := p.b.Sign(SignOptions{Intent: readIntent(map[string]any{"action": "write"}), ParentChain: []map[string]any{c.g1, broad}, ValidSeconds: 60})
	wantErrExactly(t, err, broaderPrefix+"'action'")
	// The intent asked for is inside the broad grant and inside the root:
	// still refused, for the same reason.
	_, err = p.b.Sign(SignOptions{Intent: readIntent(nil), ParentChain: []map[string]any{c.g1, broad}, ValidSeconds: 60})
	wantErrExactly(t, err, broaderPrefix+"'action'")
	_, err = GrantChain([]map[string]any{c.g1}, broad)
	wantErrExactly(t, err, broaderPrefix+"'action'")
}

func TestTheSignerRefusesAnIntermediateGrantThatOutlivesTheRoot(t *testing.T) {
	p := newFlatParties(t)
	short := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 120})
	long := rawCred(t, p.a, grantTo(p.b.DID(), nil), 7200, map[string]any{ParentGrantDigestField: mustDigest(t, short)})
	for _, intent := range []map[string]any{readIntent(nil), grantTo(p.c.DID(), nil)} {
		_, err := p.b.Sign(SignOptions{Intent: intent, ParentChain: []map[string]any{short, long}, ValidSeconds: 3600})
		wantErrExactly(t, err, broaderPrefix+"'time'")
	}
	_, err := GrantChain([]map[string]any{short}, long)
	wantErrExactly(t, err, broaderPrefix+"'time'")
}

func TestAChainBuiltByTheSignerPassesItsOwnCheck(t *testing.T) {
	// Honest chains clamp every window to the grant above, so they nest.
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	bChain := mustGrantChain(t, []map[string]any{c.g1}, c.g2)
	g3 := mustSign(t, p.b, SignOptions{Intent: grantTo(p.c.DID(), nil), ParentChain: bChain})
	handoff := mustGrantChain(t, bChain, g3)
	leaf := mustSign(t, p.c, SignOptions{Intent: readIntent(nil), ParentChain: handoff, ValidSeconds: 86400})
	if got := VerifyDelegationChain(leaf, nowISO(), 30, nil, []string{p.root.DID()}); got != "" {
		t.Fatalf("refused: %s", got)
	}
}

func TestTheSignerRefusesANestedGrantWhoseEmbeddedLinkLies(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	for field, want := range map[string]string{
		"subject": "Delegation refused: grant 2 of the grant chain embeds a link whose subject is not the delegatee of grant 1",
		"issuer":  "Delegation refused: grant 2 of the grant chain embeds a link whose issuer is not the issuer of grant 1",
	} {
		t.Run(field, func(t *testing.T) {
			links := nestedChain(p.a, jsonRoundTrip(t, c.g1), grantTo(p.b.DID(), nil))
			links[0][field] = p.mallory.DID()
			lying := rawCred(t, p.a, grantTo(p.b.DID(), nil), 3600, map[string]any{"delegationChain": linkList(links)})
			_, err := p.b.Sign(SignOptions{Intent: readIntent(nil), ParentCredential: lying, ValidSeconds: 60})
			wantErrExactly(t, err, want)
			_, err = checkGrantChain([]map[string]any{c.g1, lying}, readIntent(nil))
			wantErrExactly(t, err, want)
		})
	}
}

// sameMap reports whether two maps are the same map object.
func sameMap(a, b any) bool {
	x, y := reflect.ValueOf(a), reflect.ValueOf(b)
	return x.Kind() == reflect.Map && y.Kind() == reflect.Map && x.UnsafePointer() == y.UnsafePointer()
}

func TestLinksShareNothingWithTheCallersGrants(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	handed := mustGrantChain(t, []map[string]any{c.g1}, c.g2)
	before := jsonRoundTrip(t, map[string]any{"chain": linkList(handed)})
	cred := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: handed, ValidSeconds: 60})
	links, _ := jsonList(cred["credentialSubject"].(map[string]any)["delegationChain"])
	first := links[0].(map[string]any)
	if !sameJCS(t, first["parentCredential"], handed[0]) || sameMap(first["parentCredential"], handed[0]) {
		t.Fatal("link 0's grant is not a copy of grant 1")
	}
	if sameMap(first["intent"], handed[1]["credentialSubject"].(map[string]any)["intent"]) {
		t.Fatal("link 0's intent is grant 2's intent object")
	}
	first["intent"].(map[string]any)["action"] = "write"
	pcSubject(links[1].(map[string]any))["intent"].(map[string]any)["action"] = "write"
	if !sameJCS(t, map[string]any{"chain": linkList(handed)}, before) {
		t.Fatal("editing the links edited the caller's grants")
	}
	// Links copied from an older nested grant are copies too.
	nested := nestedGrant(t, p.a, c.g1, grantTo(p.b.DID(), nil), 1800)
	out := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentCredential: nested, ValidSeconds: 60})
	outLinks, _ := jsonList(out["credentialSubject"].(map[string]any)["delegationChain"])
	nestedLinks, _ := jsonList(nested["credentialSubject"].(map[string]any)["delegationChain"])
	copied, embedded := outLinks[0].(map[string]any), nestedLinks[0].(map[string]any)
	if !sameJCS(t, copied, embedded) || sameMap(copied, embedded) || sameMap(copied["parentCredential"], embedded["parentCredential"]) {
		t.Fatal("the copied link shares objects with the nested grant")
	}
	// And the intent a caller signs with is not inside the links.
	intent := readIntent(nil)
	leaf := mustSign(t, p.b, SignOptions{Intent: intent, ParentChain: handed, ValidSeconds: 60})
	leafLinks, _ := jsonList(leaf["credentialSubject"].(map[string]any)["delegationChain"])
	if sameMap(leafLinks[len(leafLinks)-1].(map[string]any)["intent"], leaf["credentialSubject"].(map[string]any)["intent"]) {
		t.Fatal("the last link's intent is the credential's intent object")
	}
}

func TestAnIssuerObjectIsCarriedAsItsID(t *testing.T) {
	p := newFlatParties(t)
	grant := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	grant = resign(t, p.root, grant, func(cred, _ map[string]any) {
		cred["issuer"] = map[string]any{"id": p.root.DID(), "name": "Root"}
	})
	cred := mustSign(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: grant, ValidSeconds: 60})
	links, _ := jsonList(cred["credentialSubject"].(map[string]any)["delegationChain"])
	if got := links[0].(map[string]any)["issuer"]; got != p.root.DID() {
		t.Fatalf("link issuer %v", got)
	}
	if got := VerifyDelegationChain(cred, nowISO(), 30, nil, []string{p.root.DID()}); got != "" {
		t.Fatalf("refused: %s", got)
	}
}

func TestTheSignerRefusesAnIssuerThatIsNotADIDString(t *testing.T) {
	p := newFlatParties(t)
	for name, issuer := range map[string]any{
		"number":    42.0,
		"id_number": map[string]any{"id": 5.0},
		"no_id":     map[string]any{"name": "Root"},
		"list":      []any{"did:key:z"},
		"id_list":   map[string]any{"id": []any{p.root.DID()}},
		"true":      true,
		"id_null":   map[string]any{"id": nil},
	} {
		t.Run(name, func(t *testing.T) {
			grant := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
			grant = resign(t, p.root, grant, func(cred, _ map[string]any) { cred["issuer"] = issuer })
			_, err := p.a.Sign(SignOptions{Intent: readIntent(nil), ParentCredential: grant, ValidSeconds: 60})
			wantErrExactly(t, err, "Delegation refused: grant 1 of the grant chain has an issuer that is not a string or an object with a string id")
		})
	}
}

func TestADigestErrorNamesTheKindOfErrorOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		value any
		kind  string
	}{
		"nan":        {math.NaN(), "ValueError"},
		"infinity":   {math.Inf(-1), "ValueError"},
		"not_json":   {map[string]any{"secret-value": make(chan int)}, "TypeError"},
		"not_utf8":   {"secret-value\xff", "UnicodeEncodeError"},
		"bad_number": {json.Number("secret-value"), "ValueError"},
	} {
		_, err := GrantDigest(map[string]any{"x": tc.value})
		if !errors.Is(err, ErrGrantDigest) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if want := "vouch: the grant has no digest: not plain JSON (" + tc.kind + ")"; err.Error() != want {
			t.Fatalf("%s: %q, want %q", name, err, want)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "chan") {
			t.Fatalf("%s: the message names the value: %q", name, err)
		}
	}
}

// ---------------------------------------------------------------------------
// Go port details: the signer's delegatee check, the proof binding cut,
// Python's repr and ==
// ---------------------------------------------------------------------------

func TestADelegateeThatIsNotAStringNamesSomeoneElse(t *testing.T) {
	// N-3: a present delegatee that is not a string names someone other than
	// this signer, as in the Python reference; a falsy one names nobody.
	p := newFlatParties(t)
	grantWith := func(delegatee any) map[string]any {
		grant := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
		return resign(t, p.root, grant, func(cred, _ map[string]any) {
			cred["credentialSubject"].(map[string]any)["intent"].(map[string]any)["delegatee"] = delegatee
		})
	}
	for delegatee, shown := range map[any]string{5.0: "5", true: "True", "did:key:zOther": "'did:key:zOther'"} {
		_, err := p.a.Sign(SignOptions{Intent: readIntent(nil), ParentCredential: grantWith(delegatee), ValidSeconds: 60})
		wantErrExactly(t, err, "Delegation refused: the parent grant names delegatee "+shown+", not this signer '"+p.a.DID()+"'")
	}
	_, err := p.a.Sign(SignOptions{Intent: readIntent(nil), ParentCredential: grantWith([]any{p.a.DID()}), ValidSeconds: 60})
	wantErrExactly(t, err, "Delegation refused: the parent grant names delegatee ['"+p.a.DID()+"'], not this signer '"+p.a.DID()+"'")
	for _, falsy := range []any{nil, "", 0.0, false, []any{}, map[string]any{}} {
		_, err := p.a.Sign(SignOptions{Intent: readIntent(nil), ParentCredential: grantWith(falsy), ValidSeconds: 60})
		wantErrContaining(t, err, "names no delegatee")
	}
}

func TestParentProofValueIsCutAt64CodePoints(t *testing.T) {
	// L-4: Python's value[:64] counts code points, not bytes.
	for _, tc := range []struct{ in, want string }{
		{strings.Repeat("é", 70), strings.Repeat("é", 64)},
		{strings.Repeat("a", 63) + "日本", strings.Repeat("a", 63) + "日"},
		{strings.Repeat("😀", 64), strings.Repeat("😀", 64)},
		{"short", "short"},
		{"", ""},
	} {
		if got := firstCodePoints(tc.in, 64); got != tc.want {
			t.Fatalf("firstCodePoints(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	grant := map[string]any{
		"issuer": "did:key:z", "proof": map[string]any{"proofValue": strings.Repeat("é", 70)},
		"credentialSubject": map[string]any{"intent": grantTo("did:key:y", nil)},
	}
	link, err := delegationLink(grant, readIntent(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := link["parentProofValue"]; got != strings.Repeat("é", 64) {
		t.Fatalf("parentProofValue %q", got)
	}
	if got := linksFromGrants([]map[string]any{grant})[0].ParentProofValue; got != strings.Repeat("é", 64) {
		t.Fatalf("passport parentProofValue %q", got)
	}
}

func TestPyReprOfListsObjectsAndNumbers(t *testing.T) {
	// L-2: lists and objects render item by item, numbers as Python prints
	// the int or float json.loads makes of them.
	for _, tc := range []struct {
		in   any
		want string
	}{
		{[]any{"a", 1.0, nil, true, []any{}, map[string]any{}}, "['a', 1, None, True, [], {}]"},
		{map[string]any{"b": 1.0, "a": []any{"it's"}}, `{'a': ["it's"], 'b': 1}`},
		{map[string]any{"it's": false}, `{"it's": False}`},
		{[]map[string]any{{"id": 5.0}}, "[{'id': 5}]"},
		{[]any{[]any{"\x00"}}, `[['\x00']]`},
		{1.5, "1.5"},
		{-2.5e-07, "-2.5e-07"},
		{1e16, "1e+16"},
		{1e22, "1e+22"},
		{1e-05, "1e-05"},
		{0.0001, "0.0001"},
		{0.1, "0.1"},
		{123456789012345680.0, "1.2345678901234568e+17"},
		{-1.5e300, "-1.5e+300"},
		{math.Inf(1), "inf"},
		{math.Inf(-1), "-inf"},
		{math.NaN(), "nan"},
		{json.Number("5"), "5"},
		{json.Number("5.0"), "5.0"},
		{json.Number("1e15"), "1000000000000000.0"},
		{json.Number("1234567890123456.0"), "1234567890123456.0"},
		{json.Number("12345678901234567890"), "12345678901234567890"},
		{json.Number("9007199254740993"), "9007199254740993"},
		{json.Number("1e400"), "inf"},
		{json.Number("-1e400"), "-inf"},
		{7, "7"},
		{int64(-3), "-3"},
		{false, "False"},
	} {
		if got := pyRepr(tc.in); got != tc.want {
			t.Fatalf("pyRepr(%#v) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestPyEqualIsPythonEquality(t *testing.T) {
	for _, tc := range []struct {
		a, b any
		want bool
	}{
		{"did:key:z", "did:key:z", true},
		{"did:key:z", "did:key:y", false},
		{nil, nil, true},
		{nil, "", false},
		{1.0, json.Number("1"), true},
		{true, 1.0, true},
		{false, 0.0, true},
		{"1", 1.0, false},
		{[]any{1.0}, []any{json.Number("1.0")}, true},
		{map[string]any{"a": 1.0}, map[string]any{"a": true}, true},
		{map[string]any{"a": 1.0}, map[string]any{"b": 1.0}, false},
		{[]any{"x"}, "x", false},
		{json.Number("12345678901234567891"), json.Number("12345678901234567890"), false},
		{math.NaN(), math.NaN(), false},
	} {
		if got := pyEqual(tc.a, tc.b); got != tc.want {
			t.Fatalf("pyEqual(%#v, %#v) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestDeepCopyJSONSharesNothing(t *testing.T) {
	inner := []string{"read", "write"}
	value := map[string]any{
		"list":  []any{map[string]any{"k": "v"}},
		"maps":  []map[string]any{{"k": "v"}},
		"typed": inner,
		"ptr":   &inner,
		"n":     json.Number("1"),
	}
	out := deepCopyJSON(value).(map[string]any)
	if !reflect.DeepEqual(out, value) {
		t.Fatalf("copy %v differs from %v", out, value)
	}
	out["list"].([]any)[0].(map[string]any)["k"] = "edited"
	out["maps"].([]map[string]any)[0]["k"] = "edited"
	out["typed"].([]string)[0] = "edited"
	(*out["ptr"].(*[]string))[1] = "edited"
	if value["list"].([]any)[0].(map[string]any)["k"] != "v" || value["maps"].([]map[string]any)[0]["k"] != "v" ||
		inner[0] != "read" || inner[1] != "write" {
		t.Fatalf("editing the copy edited the original: %v", value)
	}
}

// ---------------------------------------------------------------------------
// The grant chain helpers: grants that are not objects, malformed roots,
// copies, and parents with no JCS form
// ---------------------------------------------------------------------------

const noIntentObject = "Delegation refused: the parent grant carries no intent object"

func TestTheHelpersRefuseAGrantThatIsNotAnObject(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	nested := nestedGrant(t, p.a, c.g1, grantTo(p.b.DID(), nil), 1800)
	for name, grants := range map[string][]map[string]any{
		"alone":        {nil},
		"last":         {c.g1, nil},
		"first":        {nil, c.g1},
		"before_older": {nil, nested},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := checkGrantChain(grants, readIntent(nil))
			wantErrExactly(t, err, noIntentObject)
			_, err = chainLinks(grants, readIntent(nil))
			wantErrExactly(t, err, noIntentObject)
		})
	}
}

func TestTheHelpersRefuseAGrantWhoseSubjectCarriesNoIntent(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	noIntent := deepCopy(t, c.g2)
	delete(noIntent["credentialSubject"].(map[string]any), "intent")
	noSubject := deepCopy(t, c.g2)
	noSubject["credentialSubject"] = "subject"
	for name, bad := range map[string]map[string]any{"no_intent": noIntent, "no_subject": noSubject} {
		t.Run(name, func(t *testing.T) {
			_, err := checkGrantChain([]map[string]any{c.g1, bad}, readIntent(nil))
			wantErrExactly(t, err, noIntentObject)
			_, err = chainLinks([]map[string]any{c.g1, bad}, readIntent(nil))
			wantErrExactly(t, err, noIntentObject)
			_, err = GrantChain([]map[string]any{c.g1}, bad)
			wantErrExactly(t, err, noIntentObject)
		})
	}
	// The exported entry point never hands a nil grant to the helpers.
	_, err := GrantChain([]map[string]any{c.g1}, nil)
	wantErrExactly(t, err, "grant must be a signed grant (a dict)")
	_, err = GrantChain([]map[string]any{nil}, c.g2)
	wantErrExactly(t, err, "Delegation refused: every grant in the grant chain must be an object")
}

func TestAMalformedFirstGrantIsNamedAsMalformed(t *testing.T) {
	p := newFlatParties(t)
	editIntent := func(key string, value any) map[string]any {
		g := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
		return resign(t, p.root, g, func(cred, _ map[string]any) {
			cred["credentialSubject"].(map[string]any)["intent"].(map[string]any)[key] = value
		})
	}
	for _, dimension := range []string{"rate", "policy", "action", "resource", "time"} {
		t.Run(dimension, func(t *testing.T) {
			var g1 map[string]any
			switch dimension {
			case "rate":
				g1 = rawCred(t, p.root, grantTo(p.a.DID(), map[string]any{"rate": "lots"}), 3600, nil)
			case "policy":
				g1 = rawCred(t, p.root, grantTo(p.a.DID(), map[string]any{"policy": []any{"not", "an", "object"}}), 3600, nil)
			case "action":
				g1 = editIntent("action", 7.0)
			case "resource":
				g1 = editIntent("resource", 7.0)
			default:
				g := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
				g1 = resign(t, p.root, g, func(cred, _ map[string]any) { cred["validUntil"] = "soon" })
			}
			g2 := rawCred(t, p.a, grantTo(p.b.DID(), nil), 600, map[string]any{ParentGrantDigestField: mustDigest(t, g1)})
			want := "Delegation refused: grant 1 of the grant chain has a malformed '" + dimension + "'"
			_, err := checkGrantChain([]map[string]any{g1, g2}, readIntent(nil))
			wantErrExactly(t, err, want)
			for _, intent := range []map[string]any{readIntent(nil), grantTo(p.c.DID(), nil)} {
				_, err := p.b.Sign(SignOptions{Intent: intent, ParentChain: []map[string]any{g1, g2}, ValidSeconds: 60})
				wantErrExactly(t, err, want)
			}
			_, err = GrantChain([]map[string]any{g1}, g2)
			wantErrExactly(t, err, want)
		})
	}
}

func TestAMalformedLaterGrantIsStillBroader(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	g2 := rawCred(t, p.a, grantTo(p.b.DID(), map[string]any{"rate": "lots"}), 1800,
		map[string]any{ParentGrantDigestField: mustDigest(t, c.g1)})
	_, err := checkGrantChain([]map[string]any{c.g1, g2}, readIntent(nil))
	wantErrExactly(t, err, broaderPrefix+"'rate'")
}

func TestGrantChainReturnsCopies(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	given := []map[string]any{c.g1, c.g2}
	before := jsonRoundTrip(t, map[string]any{"chain": linkList(given)})
	handoff := mustGrantChain(t, []map[string]any{c.g1}, c.g2)
	if !sameJCS(t, linkList(handoff), linkList(given)) {
		t.Fatal("the copy differs from the grants")
	}
	if sameMap(handoff[0], c.g1) || sameMap(handoff[1], c.g2) ||
		sameMap(handoff[1]["credentialSubject"], c.g2["credentialSubject"]) {
		t.Fatal("the grant chain shares an object with the grants")
	}
	handoff[0]["credentialSubject"].(map[string]any)["intent"].(map[string]any)["action"] = "write"
	proof, ok := handoff[1]["proof"].(map[string]any)
	if !ok {
		t.Fatalf("proof %T", handoff[1]["proof"])
	}
	proof["proofValue"] = "z"
	if !sameJCS(t, map[string]any{"chain": linkList(given)}, before) {
		t.Fatal("editing the grant chain edited the grants")
	}

	// A chain passed in is copied too.
	handed := mustGrantChain(t, []map[string]any{c.g1}, c.g2)
	sub := mustSign(t, p.b, SignOptions{Intent: grantTo(p.c.DID(), nil), ParentChain: handed, ValidSeconds: 600})
	longer := mustGrantChain(t, handed, sub)
	if !sameJCS(t, linkList(longer[:2]), linkList(handed)) || sameMap(longer[0], handed[0]) ||
		sameMap(longer[1], handed[1]) || sameMap(longer[2], sub) {
		t.Fatal("the longer chain shares an object with the chain or the grant passed in")
	}
}

const parentNotPlain = "Delegation refused: the parent grant is not plain JSON, so it has no digest"

func TestASubGrantUnderAParentWithNoJCSFormIsRefused(t *testing.T) {
	p := newFlatParties(t)
	c := newRulesChain(t, p)
	// A signed grant that then had a NaN written into it: it has no JCS form,
	// so no digest.
	nanGrant := func(s *Signer, intent map[string]any, validSeconds int, fields map[string]any) map[string]any {
		g := rawCred(t, s, intent, validSeconds, fields)
		g["credentialSubject"].(map[string]any)["intent"].(map[string]any)["note"] = math.NaN()
		return g
	}
	badRoot := nanGrant(p.root, grantTo(p.a.DID(), nil), 3600, nil)
	_, err := p.a.Sign(SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: badRoot, ValidSeconds: 60})
	wantErrExactly(t, err, parentNotPlain)
	if errors.Is(err, ErrGrantDigest) {
		t.Fatal("the refusal is a digest error")
	}
	_, err = p.a.SignHybrid(SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: badRoot, ValidSeconds: 60})
	wantErrExactly(t, err, parentNotPlain)

	// The direct parent of a grant chain.
	badMid := nanGrant(p.a, grantTo(p.b.DID(), nil), 1800, map[string]any{ParentGrantDigestField: mustDigest(t, c.g1)})
	_, err = p.b.Sign(SignOptions{Intent: grantTo(p.c.DID(), nil), ParentChain: []map[string]any{c.g1, badMid}, ValidSeconds: 60})
	wantErrExactly(t, err, parentNotPlain)

	// An older nested grant whose embedded grant has no JCS form.
	nested := nestedGrant(t, p.a, c.g1, grantTo(p.b.DID(), nil), 1800)
	links := nested["credentialSubject"].(map[string]any)["delegationChain"].([]any)
	links[0].(map[string]any)["parentCredential"].(map[string]any)["credentialSubject"].(map[string]any)["intent"].(map[string]any)["note"] = math.Inf(1)
	_, err = p.b.Sign(SignOptions{Intent: readIntent(nil), ParentCredential: nested, ValidSeconds: 60})
	wantErrExactly(t, err, parentNotPlain)

	// GrantDigest itself still reports the kind of error.
	if _, err := GrantDigest(badRoot); !errors.Is(err, ErrGrantDigest) {
		t.Fatalf("GrantDigest: %v", err)
	}
}
