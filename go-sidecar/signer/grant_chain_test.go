package signer

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/vouch-protocol/vouch/go-sidecar/attenuation"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/jcs"
)

// Flat delegation chains: grant digests, sub-grants that name their parent
// grant, grant chains, and the binding rule the signer, the verifier and the
// fleet check share (grant_chain.go). Mirrors tests/test_flat_delegation.py.
//
// Adversarial by default: spliced chains (one delegate holding grants from
// two roots), truncated and padded chains, digests in other spellings,
// binding fields of the wrong type, and hand-built chains the signer would
// refuse.

const flatCAL = "https://calendar.example.com/team"

// didKeySigner (hardening_test.go) makes each party.

func grantTo(delegatee string, extra map[string]any) map[string]any {
	m := map[string]any{"action": "read", "target": "calendar", "resource": flatCAL, "delegatee": delegatee}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func readIntent(extra map[string]any) map[string]any {
	m := map[string]any{"action": "read", "target": "calendar", "resource": flatCAL}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

type flatParties struct{ root, root2, a, b, c, mallory *Signer }

func newFlatParties(t *testing.T) flatParties {
	return flatParties{didKeySigner(t), didKeySigner(t), didKeySigner(t), didKeySigner(t), didKeySigner(t), didKeySigner(t)}
}

func mustSign(t *testing.T, s *Signer, opts SignOptions) map[string]any {
	t.Helper()
	cred, err := s.Sign(opts)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return cred
}

func mustGrantChain(t *testing.T, parent []map[string]any, grant map[string]any) []map[string]any {
	t.Helper()
	chain, err := GrantChain(parent, grant)
	if err != nil {
		t.Fatalf("GrantChain: %v", err)
	}
	return chain
}

// flatChain is root -> a -> b through the signer: g2 names g1 by digest.
type flatChain struct {
	g1, g2 map[string]any
	bChain []map[string]any
}

func newFlatChain(t *testing.T, p flatParties) flatChain {
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g2 := mustSign(t, p.a, SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: g1, ValidSeconds: 3600})
	return flatChain{g1: g1, g2: g2, bChain: mustGrantChain(t, []map[string]any{g1}, g2)}
}

func mustDigest(t *testing.T, grant map[string]any) string {
	t.Helper()
	d, err := GrantDigest(grant)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func nowISO() string { return formatISO8601(time.Now()) }

// verifyAll returns the chain reason code, after checking the full verifier
// agrees, on the credential as built and as read off the wire.
func verifyAll(t *testing.T, cred map[string]any, holder *Signer, roots []string) string {
	t.Helper()
	reason := VerifyDelegationChain(cred, nowISO(), 30, nil, roots)
	for form, c := range map[string]map[string]any{"built": cred, "wire": jsonRoundTrip(t, cred)} {
		if got := VerifyDelegationChain(c, nowISO(), 30, nil, roots); got != reason {
			t.Fatalf("%s: chain verdict %q, built %q", form, got, reason)
		}
		ok, _, err := VerifyWith(c, WithPublicKey(holder.PublicKeyEd25519()), namedRoots(roots), WithoutReplayStore())
		if err != nil {
			t.Fatalf("%s: verify: %v", form, err)
		}
		if ok != (reason == "") {
			t.Fatalf("%s: full verify = %v, chain reason %q", form, ok, reason)
		}
	}
	return reason
}

// chainLinksFor is a deep copy of the links for a read credential under
// grants, built with no signer checks.
func chainLinksFor(t *testing.T, grants []map[string]any) []map[string]any {
	t.Helper()
	links, err := chainLinks(grants, readIntent(nil))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(links)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// forge is a credential by holder over a chain put together by hand.
func forge(t *testing.T, holder *Signer, links []map[string]any) map[string]any {
	return mustSign(t, holder, SignOptions{Intent: readIntent(nil), DelegationChain: links})
}

// withSubject is a grant by s whose credentialSubject carries fields as given.
func withSubject(t *testing.T, s *Signer, intent map[string]any, fields map[string]any) map[string]any {
	t.Helper()
	cred, err := BuildVouchCredential(BuildVouchCredentialOptions{IssuerDID: s.DID(), Intent: intent, ValidSeconds: 600})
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

func pcSubject(link map[string]any) map[string]any {
	return link["parentCredential"].(map[string]any)["credentialSubject"].(map[string]any)
}

func wantErrContaining(t *testing.T, err error, fragments ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want one containing %q", fragments)
	}
	for _, f := range fragments {
		if !strings.Contains(err.Error(), f) {
			t.Fatalf("error %q does not contain %q", err, f)
		}
	}
}

// ---------------------------------------------------------------------------
// GrantDigest
// ---------------------------------------------------------------------------

func TestGrantDigestIsMultibaseMultihashSHA256OfTheJCSForm(t *testing.T) {
	c := newFlatChain(t, newFlatParties(t))
	canonical, err := jcs.Canonicalize(c.g1)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonical)
	want := "u" + base64.RawURLEncoding.EncodeToString(append([]byte{0x12, 0x20}, sum[:]...))
	if got := mustDigest(t, c.g1); got != want {
		t.Fatalf("digest %s, want %s", got, want)
	}
	if len(want) != 47 || strings.Contains(want, "=") {
		t.Fatalf("digest %q is not 47 unpadded characters", want)
	}
}

func TestGrantDigestIgnoresKeyOrderAndCoversTheProof(t *testing.T) {
	c := newFlatChain(t, newFlatParties(t))
	if mustDigest(t, jsonRoundTrip(t, c.g1)) != mustDigest(t, c.g1) {
		t.Fatal("the wire form has another digest")
	}
	edited := jsonRoundTrip(t, c.g1)
	proof := edited["proof"].(map[string]any)
	value := proof["proofValue"].(string)
	last := "2"
	if strings.HasSuffix(value, "2") {
		last = "3"
	}
	proof["proofValue"] = value[:len(value)-1] + last
	if mustDigest(t, edited) == mustDigest(t, c.g1) {
		t.Fatal("the digest does not cover the proof")
	}
}

func TestGrantDigestRefusesWhatHasNoJCSForm(t *testing.T) {
	for name, grant := range map[string]map[string]any{
		"nan":          {"n": math.NaN()},
		"infinity":     {"n": math.Inf(1)},
		"not_utf8":     {"s": "\xff"},
		"not_json":     {"x": make(chan int)},
		"nil":          nil,
		"nested_nan":   {"credentialSubject": map[string]any{"a": []any{math.Inf(-1)}}},
		"not_utf8_key": {"\xfe": "x"},
	} {
		if _, err := GrantDigest(grant); !errors.Is(err, ErrGrantDigest) {
			t.Fatalf("%s: err = %v, want ErrGrantDigest", name, err)
		}
	}
}

func TestAGrantWithoutAJCSFormIsMalformedInTheBindingRule(t *testing.T) {
	c := newFlatChain(t, newFlatParties(t))
	links := chainLinksFor(t, c.bChain)
	pcSubject(links[0])["extra"] = math.NaN()
	if got := chainBindingProblem(links); got != ReasonMalformedDelegation {
		t.Fatalf("got %q", got)
	}
	// The verifier never sees it as anything but malformed (its size guard
	// refuses such a chain first).
	cred := map[string]any{"credentialSubject": map[string]any{"delegationChain": linkList(links)}}
	if got := VerifyDelegationChain(cred, nowISO(), 30, nil, []string{"did:key:z"}); got != ReasonMalformedDelegation {
		t.Fatalf("got %q", got)
	}
}

// ---------------------------------------------------------------------------
// What the signer writes
// ---------------------------------------------------------------------------

func TestASubGrantIsBareAndNamesItsParent(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	subject := c.g2["credentialSubject"].(map[string]any)
	if _, has := subject["delegationChain"]; has {
		t.Fatal("a sub-grant carries a delegationChain")
	}
	if subject[ParentGrantDigestField] != mustDigest(t, c.g1) {
		t.Fatal("a sub-grant does not name its parent")
	}
	// A sub-grant of a sub-grant names its direct parent, not the root.
	g3 := mustSign(t, p.b, SignOptions{Intent: grantTo(p.c.DID(), nil), ParentChain: c.bChain})
	g3Subject := g3["credentialSubject"].(map[string]any)
	if g3Subject[ParentGrantDigestField] != mustDigest(t, c.g2) {
		t.Fatal("a sub-sub-grant does not name its direct parent")
	}
	if _, has := g3Subject["delegationChain"]; has {
		t.Fatal("a sub-sub-grant carries a delegationChain")
	}
	// A root grant carries neither binding.
	rootSubject := c.g1["credentialSubject"].(map[string]any)
	if _, has := rootSubject[ParentGrantDigestField]; has {
		t.Fatal("a root grant carries a digest")
	}
	if _, has := rootSubject["delegationChain"]; has {
		t.Fatal("a root grant carries a chain")
	}
}

func TestACredentialGetsOneLinkPerGrantInTheExistingShape(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(map[string]any{"resource": flatCAL + "/events"}), ParentChain: c.bChain})
	subject := leaf["credentialSubject"].(map[string]any)
	if _, has := subject[ParentGrantDigestField]; has {
		t.Fatal("a credential carries a parentGrantDigest")
	}
	links := subject["delegationChain"].([]any)
	grants := []map[string]any{c.g1, c.g2}
	nextIntents := []any{c.g2["credentialSubject"].(map[string]any)["intent"], subject["intent"]}
	if len(links) != 2 {
		t.Fatalf("%d links", len(links))
	}
	for i, raw := range links {
		link := raw.(map[string]any)
		grant := grants[i]
		if len(link) != 7 {
			t.Fatalf("link %d has fields %v", i, link)
		}
		binding := parentProofBindingValue(grant)
		if len(binding) > 64 {
			binding = binding[:64]
		}
		grantIntent := grant["credentialSubject"].(map[string]any)["intent"].(map[string]any)
		if !sameJCS(t, link["parentCredential"], grant) || link["issuer"] != grant["issuer"] ||
			link["subject"] != grantIntent["delegatee"] || !sameJCS(t, link["intent"], nextIntents[i]) ||
			link["validFrom"] != grant["validFrom"] || link["validUntil"] != grant["validUntil"] ||
			link["parentProofValue"] != binding {
			t.Fatalf("link %d is not the link for grant %d: %v", i, i+1, link)
		}
		// Grants are bare: nothing nests inside them.
		if _, has := pcSubject(link)["delegationChain"]; has {
			t.Fatalf("link %d's grant embeds a chain", i)
		}
	}
	if got := verifyAll(t, leaf, p.b, []string{p.root.DID()}); got != "" {
		t.Fatalf("refused: %s", got)
	}
}

// grantChainOf is n signers and a grant chain of n grants through the signer,
// and a credential under it.
func grantChainOf(t *testing.T, n int) map[string]any {
	signers := make([]*Signer, n+1)
	for i := range signers {
		signers[i] = didKeySigner(t)
	}
	grants := []map[string]any{mustSign(t, signers[0], SignOptions{Intent: grantTo(signers[1].DID(), nil), ValidSeconds: 3600})}
	for i := 1; i < n; i++ {
		sub := mustSign(t, signers[i], SignOptions{Intent: grantTo(signers[i+1].DID(), nil), ParentChain: grants})
		grants = mustGrantChain(t, grants, sub)
	}
	return mustSign(t, signers[n], SignOptions{Intent: readIntent(nil), ParentChain: grants})
}

func jsonDepth(v any, depth int) int {
	best := depth
	switch x := v.(type) {
	case map[string]any:
		best = depth + 1
		for _, item := range x {
			if d := jsonDepth(item, depth+1); d > best {
				best = d
			}
		}
	case []any:
		best = depth + 1
		for _, item := range x {
			if d := jsonDepth(item, depth+1); d > best {
				best = d
			}
		}
	}
	return best
}

func TestSizeGrowsByOneGrantPerHopAndDepthStaysConstant(t *testing.T) {
	var sizes, depths []int
	for _, n := range []int{2, 3, 6} {
		leaf := jsonRoundTrip(t, grantChainOf(t, n))
		size, err := attenuation.EncodedSize(leaf["credentialSubject"].(map[string]any)["delegationChain"])
		if err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, size)
		depths = append(depths, jsonDepth(leaf, 0))
	}
	if depths[0] != depths[1] || depths[1] != depths[2] {
		t.Fatalf("depths %v", depths)
	}
	perHop := float64(sizes[2]-sizes[1]) / 3
	if math.Abs(float64(sizes[1]-sizes[0])-perHop) >= 64 {
		t.Fatalf("sizes %v are not linear", sizes)
	}
}

func TestSigningUnderAnOlderNestedGrantCopiesItsChainVerbatim(t *testing.T) {
	p := newFlatParties(t)
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	nested := nestedChain(p.a, g1, grantTo(p.b.DID(), nil))
	g2, err := BuildVouchCredential(BuildVouchCredentialOptions{
		IssuerDID: p.a.DID(), Intent: grantTo(p.b.DID(), nil), ValidSeconds: 3000, DelegationChain: nested,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.a.AttachProof(g2); err != nil {
		t.Fatal(err)
	}
	// A credential under the older grant alone reads as before.
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentCredential: g2})
	if !sameJCS(t, leaf["credentialSubject"].(map[string]any)["delegationChain"].([]any)[0], nested[0]) {
		t.Fatal("the older link was not copied verbatim")
	}
	if got := verifyAll(t, leaf, p.b, []string{p.root.DID()}); got != "" {
		t.Fatalf("refused: %s", got)
	}
	// A flat sub-grant under it, and a credential under the mixed chain.
	g3 := mustSign(t, p.b, SignOptions{Intent: grantTo(p.c.DID(), nil), ParentCredential: g2})
	if g3["credentialSubject"].(map[string]any)[ParentGrantDigestField] != mustDigest(t, g2) {
		t.Fatal("the sub-grant does not name the older grant")
	}
	mixed := mustGrantChain(t, []map[string]any{g1, g2}, g3)
	if len(mixed) != 3 || !sameJCS(t, linkList(mixed), []any{g1, g2, g3}) {
		t.Fatal("the mixed chain is not [g1, g2, g3]")
	}
	leaf = mustSign(t, p.c, SignOptions{Intent: readIntent(nil), ParentChain: mixed})
	if !sameJCS(t, leaf["credentialSubject"].(map[string]any)["delegationChain"].([]any)[0], nested[0]) {
		t.Fatal("the older link was not copied verbatim")
	}
	if got := verifyAll(t, leaf, p.c, []string{p.root.DID()}); got != "" {
		t.Fatalf("refused: %s", got)
	}
}

func TestSignHybridUnderAGrantChain(t *testing.T) {
	p := newFlatParties(t)
	g1, err := p.root.SignPostQuantum(SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	g2, err := p.a.SignPostQuantum(SignOptions{Intent: grantTo(p.b.DID(), nil), ParentChain: []map[string]any{g1}})
	if err != nil {
		t.Fatal(err)
	}
	if g2["credentialSubject"].(map[string]any)[ParentGrantDigestField] != mustDigest(t, g1) {
		t.Fatal("the hybrid sub-grant does not name its parent")
	}
	leaf, err := p.b.SignPostQuantum(SignOptions{Intent: readIntent(nil), ParentChain: mustGrantChain(t, []map[string]any{g1}, g2)})
	if err != nil {
		t.Fatal(err)
	}
	// Every proof on a grant verifies with a key the verifier knows: with no
	// ML-DSA-44 keys the hybrid grants are refused, and with them they pass.
	cfg := chainConfig{now: time.Now(), skew: 30, rootDIDs: []string{p.root.DID()}}
	if got, _ := verifyDelegationChainCfg(jsonRoundTrip(t, leaf), cfg); got != reasonSignatureInvalid {
		t.Fatalf("hybrid grants with no ML-DSA-44 keys known: %q", got)
	}
	cfg.mldsaResolver = func(did string) (*mldsa44.PublicKey, error) {
		for _, s := range []*Signer{p.root, p.a, p.b} {
			if s.DID() == did {
				return s.PublicKeyMLDSA44(), nil
			}
		}
		return nil, errors.New("unknown")
	}
	if got, _ := verifyDelegationChainCfg(jsonRoundTrip(t, leaf), cfg); got != "" {
		t.Fatalf("refused: %s", got)
	}
}

// ---------------------------------------------------------------------------
// What the signer refuses
// ---------------------------------------------------------------------------

func TestASubGrantAloneIsRefusedWithTheWholeChainAskedFor(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	_, err := p.b.Sign(SignOptions{Intent: readIntent(nil), ParentCredential: c.g2})
	if err == nil || err.Error() != "this grant names a parent grant; pass the whole grant chain (a list, root first)" {
		t.Fatalf("err = %v", err)
	}
	if _, err := p.b.SignPostQuantum(SignOptions{Intent: readIntent(nil), ParentCredential: c.g2}); err == nil || err.Error() != namesParentGrant {
		t.Fatalf("hybrid err = %v", err)
	}
}

func TestBothParentFormsAtOnceAreRefused(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	_, err := p.b.Sign(SignOptions{Intent: readIntent(nil), ParentCredential: c.g1, ParentChain: c.bChain})
	wantErrContaining(t, err, "ParentCredential", "ParentChain")
	_, err = p.b.SignPostQuantum(SignOptions{Intent: readIntent(nil), ParentCredential: c.g1, ParentChain: c.bChain})
	wantErrContaining(t, err, "ParentCredential", "ParentChain")
}

func TestTheSignerRefusesASplicedGrantChain(t *testing.T) {
	// a holds grants from two roots; its sub-grant under root2 cannot be
	// passed off under root's grant.
	p := newFlatParties(t)
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g1Other := mustSign(t, p.root2, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g2Other := mustSign(t, p.a, SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: g1Other})
	_, err := p.b.Sign(SignOptions{Intent: readIntent(nil), ParentChain: []map[string]any{g1, g2Other}})
	wantErrContaining(t, err, "not bound to the grant before it")
	_, err = GrantChain([]map[string]any{g1}, g2Other)
	wantErrContaining(t, err, "not bound")
}

func TestTheSignerRefusesChainsThatDoNotFollowOn(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	sign := func(s *Signer, chain []map[string]any) error {
		_, err := s.Sign(SignOptions{Intent: readIntent(nil), ParentChain: chain})
		return err
	}
	wantErrContaining(t, sign(p.b, []map[string]any{c.g2, c.g1}), "names delegatee")
	wantErrContaining(t, sign(p.mallory, c.bChain), "not this signer")
	wantErrContaining(t, sign(p.b, []map[string]any{}), "empty")
	wantErrContaining(t, sign(p.b, []map[string]any{c.g1, nil}), "must be an object")
	// A truncated chain: the sub-grant presented first.
	err := sign(p.b, []map[string]any{c.g2})
	if err == nil || !regexp.MustCompile(`grant 1 .* not bound`).MatchString(err.Error()) {
		t.Fatalf("err = %v", err)
	}
	unsigned := map[string]any{}
	for k, v := range c.g1 {
		if k != "proof" {
			unsigned[k] = v
		}
	}
	wantErrContaining(t, sign(p.b, []map[string]any{unsigned, c.g2}), "not a signed credential")
	// A grant chain whose middle grant names a delegatee other than the next
	// grant's issuer.
	stray := mustSign(t, p.root, SignOptions{Intent: grantTo(p.c.DID(), nil), ValidSeconds: 3600})
	err = sign(p.b, []map[string]any{stray, c.g2})
	wantErrContaining(t, err, "grant 1 of the grant chain names delegatee '"+p.c.DID()+"', but grant 2 is issued by '"+p.a.DID()+"'")
}

func TestNonExpansionIsAgainstTheWholeChain(t *testing.T) {
	// The root's cap binds two hops down even when a's grant says nothing.
	p := newFlatParties(t)
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), map[string]any{"policy": map[string]any{"maxSpend": 50}}), ValidSeconds: 3600})
	g2 := mustSign(t, p.a, SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: g1})
	chain := mustGrantChain(t, []map[string]any{g1}, g2)
	mustSign(t, p.b, SignOptions{Intent: readIntent(map[string]any{"amount": 40}), ParentChain: chain})
	_, err := p.b.Sign(SignOptions{Intent: readIntent(map[string]any{"amount": 80}), ParentChain: chain})
	wantErrContaining(t, err, "and the parent grant allows at most", "(maxSpend)")
	_, err = p.b.Sign(SignOptions{Intent: readIntent(map[string]any{"resource": "https://calendar.example.com"}), ParentChain: chain})
	wantErrContaining(t, err, "resource-narrowing")
	_, err = p.a.Sign(SignOptions{Intent: grantTo(p.b.DID(), map[string]any{"action": "delete"}), ParentCredential: g1})
	wantErrContaining(t, err, "non-expansion", "action")
}

func TestTheWindowIsClampedToTheLastGrant(t *testing.T) {
	p := newFlatParties(t)
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g2 := mustSign(t, p.a, SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: g1, ValidSeconds: 600})
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: mustGrantChain(t, []map[string]any{g1}, g2), ValidSeconds: 86400})
	leafUntil, _ := parseISO8601(leaf["validUntil"].(string))
	grantUntil, _ := parseISO8601(g2["validUntil"].(string))
	if leafUntil.After(grantUntil) || leafUntil.Before(grantUntil.Add(-2*time.Second)) {
		t.Fatalf("leaf until %v, grant until %v", leafUntil, grantUntil)
	}
	old := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidFrom: time.Now().Add(-24 * time.Hour), ValidSeconds: 60})
	_, err := p.a.Sign(SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: old})
	wantErrContaining(t, err, "expired")
}

func TestGrantChainChecksWhatItHandsOn(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	if got := mustGrantChain(t, []map[string]any{c.g1}, c.g2); len(got) != 2 || !sameJCS(t, linkList(got), []any{c.g1, c.g2}) {
		t.Fatal("GrantChain is not [g1, g2]")
	}
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: c.bChain})
	_, err := GrantChain(c.bChain, leaf)
	wantErrContaining(t, err, "names no delegatee")
	stray := mustSign(t, p.c, SignOptions{Intent: grantTo(p.a.DID(), nil)})
	_, err = GrantChain(c.bChain, stray)
	wantErrContaining(t, err, "names delegatee")
	_, err = GrantChain(nil, c.g2)
	wantErrContaining(t, err, "empty")
	_, err = GrantChain([]map[string]any{c.g1}, nil)
	wantErrContaining(t, err, "signed grant")
	// The caller's slice is never written to.
	parent := make([]map[string]any, 1, 4)
	parent[0] = c.g1
	if _, err := GrantChain(parent, c.g2); err != nil {
		t.Fatal(err)
	}
	if extended := parent[:2]; extended[1] != nil {
		t.Fatal("GrantChain wrote into the caller's backing array")
	}
}

func TestParentGrantsOfAGrantRefusesBrokenEmbeddedChains(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	for name, fields := range map[string]map[string]any{
		"chain_null":     {"delegationChain": nil},
		"chain_object":   {"delegationChain": map[string]any{}},
		"link_unsigned":  {"delegationChain": []any{map[string]any{"issuer": p.root.DID()}}},
		"link_not_obj":   {"delegationChain": []any{"x"}},
		"digest_present": {ParentGrantDigestField: mustDigest(t, c.g1)},
		"digest_null":    {ParentGrantDigestField: nil},
	} {
		g := withSubject(t, p.a, grantTo(p.b.DID(), nil), fields)
		if _, err := p.b.Sign(SignOptions{Intent: readIntent(nil), ParentCredential: g}); err == nil {
			t.Fatalf("%s: signed", name)
		}
	}
}

func TestBuildVouchCredentialNeverWritesBothBindings(t *testing.T) {
	c := newFlatChain(t, newFlatParties(t))
	_, err := BuildVouchCredential(BuildVouchCredentialOptions{
		IssuerDID: "did:key:z", Intent: grantTo("did:key:y", nil),
		DelegationChain: []map[string]any{{"issuer": "x"}}, ParentGrantDigest: mustDigest(t, c.g1),
	})
	wantErrContaining(t, err, "never both")
}

// ---------------------------------------------------------------------------
// The binding rule at verification
// ---------------------------------------------------------------------------

func TestSplicingOneDelegateTwoRootsIsRefused(t *testing.T) {
	// a holds a grant from root and one from root2. b's grant from a was made
	// under root2's grant; b presents it under root's grant.
	p := newFlatParties(t)
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g1Other := mustSign(t, p.root2, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g2Other := mustSign(t, p.a, SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: g1Other})
	honest := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: mustGrantChain(t, []map[string]any{g1Other}, g2Other)})
	if got := verifyAll(t, honest, p.b, []string{p.root2.DID()}); got != "" {
		t.Fatalf("honest chain refused: %s", got)
	}
	// Every other check passes: continuity, the trusted start, each signature.
	forged := forge(t, p.b, chainLinksFor(t, []map[string]any{g1, g2Other}))
	if got := verifyAll(t, forged, p.b, []string{p.root.DID()}); got != ReasonParentMismatch {
		t.Fatalf("got %q", got)
	}
}

func TestAStandaloneGrantCannotBeSlottedIn(t *testing.T) {
	// Before flat chains, any grant to b from a could follow any grant to a.
	p := newFlatParties(t)
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	loose := mustSign(t, p.a, SignOptions{Intent: grantTo(p.b.DID(), nil), ValidSeconds: 600})
	if got := verifyAll(t, forge(t, p.b, chainLinksFor(t, []map[string]any{g1, loose})), p.b, []string{p.root.DID()}); got != ReasonParentMismatch {
		t.Fatalf("got %q", got)
	}
}

func TestTheFirstGrantMustBeARootGrant(t *testing.T) {
	// Dropping the root grant and trusting a does not help.
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	links := chainLinksFor(t, c.bChain)[1:]
	if got := verifyAll(t, forge(t, p.b, links), p.b, []string{p.a.DID()}); got != ReasonParentMismatch {
		t.Fatalf("got %q", got)
	}
}

func TestBindingFieldsOfTheWrongType(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	for _, tc := range []struct {
		name   string
		fields map[string]any
		reason string
	}{
		{"digest_null", map[string]any{ParentGrantDigestField: nil}, ReasonMalformedDelegation},
		{"digest_number", map[string]any{ParentGrantDigestField: 7}, ReasonMalformedDelegation},
		{"digest_list", map[string]any{ParentGrantDigestField: []any{"u"}}, ReasonMalformedDelegation},
		{"digest_true", map[string]any{ParentGrantDigestField: true}, ReasonMalformedDelegation},
		{"digest_object", map[string]any{ParentGrantDigestField: map[string]any{"u": 1}}, ReasonMalformedDelegation},
		{"chain_null", map[string]any{"delegationChain": nil}, ReasonMalformedDelegation},
		{"chain_object", map[string]any{"delegationChain": map[string]any{}}, ReasonMalformedDelegation},
		{"chain_string", map[string]any{"delegationChain": "x"}, ReasonMalformedDelegation},
		{"digest_empty_string", map[string]any{ParentGrantDigestField: ""}, ReasonParentMismatch},
		{"chain_empty_no_digest", map[string]any{"delegationChain": []any{}}, ReasonParentMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g2 := withSubject(t, p.a, grantTo(p.b.DID(), nil), tc.fields)
			links := chainLinksFor(t, []map[string]any{c.g1, g2})
			if got := verifyAll(t, forge(t, p.b, links), p.b, []string{p.root.DID()}); got != tc.reason {
				t.Fatalf("got %q, want %q", got, tc.reason)
			}
		})
	}
}

// digestSpellings is the right SHA-256 hash of grant, spelled every way but
// the right one.
func digestSpellings(t *testing.T, grant map[string]any) map[string]string {
	t.Helper()
	canonical, err := jcs.Canonicalize(grant)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonical)
	multihash := append([]byte{0x12, 0x20}, sum[:]...)
	right := mustDigest(t, grant)
	return map[string]string{
		"base58btc":            "z" + b58Encode(multihash),
		"base64url_padded":     "u" + base64.URLEncoding.EncodeToString(multihash),
		"base16_upper":         "F" + strings.ToUpper(hex.EncodeToString(multihash)),
		"no_multihash_prefix":  "u" + base64.RawURLEncoding.EncodeToString(sum[:]),
		"other_multihash_code": "u" + base64.RawURLEncoding.EncodeToString(append([]byte{0x16, 0x20}, sum[:]...)),
		"upper_case":           strings.ToUpper(right),
		"one_pad":              right + "=",
		"leading_space":        " " + right,
		"base64_std":           "u" + base64.RawStdEncoding.EncodeToString(multihash),
	}
}

func TestDigestSpellingsOfTheRightHashAreRefused(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	right := mustDigest(t, c.g1)
	for how, value := range digestSpellings(t, c.g1) {
		if value == right {
			// Standard and URL-safe base64 agree when the hash has no + or /.
			continue
		}
		g2 := withSubject(t, p.a, grantTo(p.b.DID(), nil), map[string]any{ParentGrantDigestField: value})
		if got := verifyAll(t, forge(t, p.b, chainLinksFor(t, []map[string]any{c.g1, g2})), p.b, []string{p.root.DID()}); got != ReasonParentMismatch {
			t.Fatalf("%s: got %q", how, got)
		}
	}
	g2 := withSubject(t, p.a, grantTo(p.b.DID(), nil), map[string]any{ParentGrantDigestField: right})
	if got := verifyAll(t, forge(t, p.b, chainLinksFor(t, []map[string]any{c.g1, g2})), p.b, []string{p.root.DID()}); got != "" {
		t.Fatalf("the right digest refused: %s", got)
	}
}

func TestBothBindingsOnOneGrantAreMalformed(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	nested := linkList(nestedChain(p.a, c.g1, grantTo(p.b.DID(), nil)))
	g2 := withSubject(t, p.a, grantTo(p.b.DID(), nil), map[string]any{
		ParentGrantDigestField: mustDigest(t, c.g1), "delegationChain": nested,
	})
	if got := verifyAll(t, forge(t, p.b, chainLinksFor(t, []map[string]any{c.g1, g2})), p.b, []string{p.root.DID()}); got != ReasonMalformedDelegation {
		t.Fatalf("got %q", got)
	}
}

func TestAnOlderEmbeddedChainMustMatchTheLinksBeforeIt(t *testing.T) {
	p := newFlatParties(t)
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g1Other := mustSign(t, p.root2, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	underOther := withSubject(t, p.a, grantTo(p.b.DID(), nil), map[string]any{
		"delegationChain": linkList(nestedChain(p.a, g1Other, grantTo(p.b.DID(), nil))),
	})
	links := []map[string]any{handLink(g1, p.a.DID(), grantTo(p.b.DID(), nil)), handLink(underOther, p.b.DID(), readIntent(nil))}
	if got := verifyAll(t, forge(t, p.b, links), p.b, []string{p.root.DID()}); got != ReasonParentMismatch {
		t.Fatalf("got %q", got)
	}
	// The same older grant under the grant it really embeds is accepted.
	honest := []map[string]any{handLink(g1Other, p.a.DID(), grantTo(p.b.DID(), nil)), handLink(underOther, p.b.DID(), readIntent(nil))}
	if got := chainBindingProblem(honest); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestAnEmbeddedChainBuiltInGoReadsLikeTheWireForm(t *testing.T) {
	// A Go-built grant may carry its embedded chain as []map[string]any.
	p := newFlatParties(t)
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	nested := nestedChain(p.a, g1, grantTo(p.b.DID(), nil))
	g2 := withSubject(t, p.a, grantTo(p.b.DID(), nil), map[string]any{"delegationChain": nested})
	links := []map[string]any{handLink(g1, p.a.DID(), grantTo(p.b.DID(), nil)), handLink(g2, p.b.DID(), readIntent(nil))}
	if got := chainBindingProblem(links); got != "" {
		t.Fatalf("got %q", got)
	}
	links[0]["validUntil"] = "2099-01-01T00:00:00Z"
	if got := chainBindingProblem(links); got != ReasonParentMismatch {
		t.Fatalf("an edited link before the older grant: %q", got)
	}
}

func TestTheFirstFailingLinkDecides(t *testing.T) {
	// Links are checked in order: a mismatch at link 2 wins over a malformed
	// digest at link 3.
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	loose := withSubject(t, p.a, grantTo(p.b.DID(), nil), nil)
	bad := withSubject(t, p.b, grantTo(p.c.DID(), nil), map[string]any{ParentGrantDigestField: nil})
	if got := chainBindingProblem(chainLinksFor(t, []map[string]any{c.g1, loose, bad})); got != ReasonParentMismatch {
		t.Fatalf("got %q", got)
	}
	if got := chainBindingProblem(chainLinksFor(t, []map[string]any{c.g1, c.g2, bad})); got != ReasonMalformedDelegation {
		t.Fatalf("got %q", got)
	}
}

func TestBindingRunsBeforeAnyKeyIsFetched(t *testing.T) {
	// A spliced chain whose root is a did:web is refused without a fetch.
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	links := chainLinksFor(t, c.bChain)
	pcSubject(links[1])[ParentGrantDigestField] = "u" + strings.Repeat("A", 46)
	root := "did:web:root.example"
	links[0]["issuer"] = root
	links[0]["parentCredential"].(map[string]any)["issuer"] = root
	forged := forge(t, p.b, links)
	fetched := 0
	noFetch := func(string) (ed25519.PublicKey, error) {
		fetched++
		return nil, errors.New("a key was looked up")
	}
	now, _ := parseISO8601(nowISO())
	got, _ := verifyDelegationChainCfg(forged, chainConfig{now: now, skew: 30, rootDIDs: []string{root}, keyResolver: noFetch})
	if got != ReasonParentMismatch {
		t.Fatalf("got %q", got)
	}
	ok, _, err := VerifyWith(forged, WithPublicKey(p.b.PublicKeyEd25519()), WithTrustedRoot(root),
		WithKeyResolver(noFetch), WithoutReplayStore())
	if ok || err != nil {
		t.Fatalf("full verify = %v, %v", ok, err)
	}
	if fetched != 0 {
		t.Fatalf("%d keys were looked up", fetched)
	}
}

func TestATamperedGrantIsRefusedEitherWay(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	leaf := jsonRoundTrip(t, mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: c.bChain}))
	copyLinks := func() []map[string]any {
		var out []map[string]any
		for _, l := range jsonRoundTrip(t, leaf)["credentialSubject"].(map[string]any)["delegationChain"].([]any) {
			out = append(out, l.(map[string]any))
		}
		return out
	}
	links := copyLinks()
	pcSubject(links[0])["intent"].(map[string]any)["action"] = []any{"read", "delete"}
	if got := verifyAll(t, forge(t, p.b, links), p.b, []string{p.root.DID()}); got != ReasonParentMismatch {
		t.Fatalf("tampered first grant: %q", got)
	}
	links = copyLinks()
	pcSubject(links[1])["intent"].(map[string]any)["action"] = "update"
	if got := verifyAll(t, forge(t, p.b, links), p.b, []string{p.root.DID()}); got != "delegation_signature_invalid" {
		t.Fatalf("tampered last grant: %q", got)
	}
}

func TestALinkWithoutItsGrantStillReadsAsUnsigned(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	for _, tc := range []struct {
		name  string
		value any
	}{{"absent", nil}, {"null", nil}, {"string", "g2"}, {"list", []any{}}} {
		links := chainLinksFor(t, c.bChain)
		if tc.name == "absent" {
			delete(links[1], "parentCredential")
		} else {
			links[1]["parentCredential"] = tc.value
		}
		if got := verifyAll(t, forge(t, p.b, links), p.b, []string{p.root.DID()}); got != "delegation_link_unsigned" {
			t.Fatalf("%s: got %q", tc.name, got)
		}
	}
}

func TestChainBindingProblemCalledDirectly(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	links := chainLinksFor(t, c.bChain)
	if got := chainBindingProblem(links); got != "" {
		t.Fatalf("got %q", got)
	}
	if got := chainBindingProblem(nil); got != "" {
		t.Fatalf("empty chain: %q", got)
	}
	// A link without a grant object is malformed when the rule is reached
	// directly.
	links[1]["parentCredential"] = "g2"
	if got := chainBindingProblem(links); got != ReasonMalformedDelegation {
		t.Fatalf("got %q", got)
	}
	if got := chainBindingProblem([]map[string]any{nil}); got != ReasonMalformedDelegation {
		t.Fatalf("nil link: %q", got)
	}
	// A grant whose credentialSubject is not an object reads as a bare grant:
	// a root at link 1, unbound at link 2.
	odd := chainLinksFor(t, c.bChain)
	odd[0]["parentCredential"].(map[string]any)["credentialSubject"] = "x"
	if got := chainBindingProblem(odd[:1]); got != "" {
		t.Fatalf("got %q", got)
	}
	odd = chainLinksFor(t, c.bChain)
	odd[1]["parentCredential"].(map[string]any)["credentialSubject"] = []any{}
	if got := chainBindingProblem(odd); got != ReasonParentMismatch {
		t.Fatalf("got %q", got)
	}
	// A json.Number digest is not a string.
	num := chainLinksFor(t, c.bChain)
	pcSubject(num[1])[ParentGrantDigestField] = json.Number("7")
	if got := chainBindingProblem(num); got != ReasonMalformedDelegation {
		t.Fatalf("got %q", got)
	}
}

// ---------------------------------------------------------------------------
// Fleet chains
// ---------------------------------------------------------------------------

type flatFleet struct {
	g1, g1Other, g2, leaf map[string]any
	roots                 map[string][]byte
}

func newFlatFleet(t *testing.T, p flatParties) flatFleet {
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g1Other := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g2 := mustSign(t, p.a, SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: g1})
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: mustGrantChain(t, []map[string]any{g1}, g2)})
	return flatFleet{g1, g1Other, g2, leaf, map[string][]byte{p.root.DID(): p.root.PublicKeyEd25519()}}
}

func TestFleetAcceptsABoundChain(t *testing.T) {
	f := newFlatFleet(t, newFlatParties(t))
	creds := []map[string]any{f.g1, f.g2, f.leaf}
	if r := VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{TrustedRoot: f.roots, WithoutReplay: true}); !r.OK {
		t.Fatalf("refused: %s", r.Reason)
	}
	if i, code := presentedChainProblem(creds); i != -1 || code != "" {
		t.Fatalf("got (%d, %q)", i, code)
	}
}

func TestFleetRefusesADigestMismatch(t *testing.T) {
	f := newFlatFleet(t, newFlatParties(t))
	r := VerifyDelegatedChain([]map[string]any{f.g1Other, f.g2, f.leaf}, VerifyDelegatedChainOptions{TrustedRoot: f.roots, WithoutReplay: true})
	if r.OK || r.Reason != "credential 1: delegation_parent_mismatch" {
		t.Fatalf("got %v %q", r.OK, r.Reason)
	}
}

func TestFleetRefusesAFirstCredentialThatNamesAParent(t *testing.T) {
	p := newFlatParties(t)
	f := newFlatFleet(t, p)
	r := VerifyDelegatedChain([]map[string]any{f.g2, f.leaf}, VerifyDelegatedChainOptions{
		TrustedRoot: map[string][]byte{p.a.DID(): p.a.PublicKeyEd25519()}, WithoutReplay: true,
	})
	if r.OK || r.Reason != "credential 0: delegation_parent_mismatch" {
		t.Fatalf("got %v %q", r.OK, r.Reason)
	}
}

func TestFleetRefusesADigestThatIsNotAString(t *testing.T) {
	p := newFlatParties(t)
	f := newFlatFleet(t, p)
	for name, value := range map[string]any{"object": map[string]any{"u": 1}, "null": nil, "number": 7.0} {
		g2 := withSubject(t, p.a, grantTo(p.b.DID(), nil), map[string]any{ParentGrantDigestField: value})
		r := VerifyDelegatedChain([]map[string]any{f.g1, g2, f.leaf}, VerifyDelegatedChainOptions{TrustedRoot: f.roots, WithoutReplay: true})
		if r.OK || r.Reason != "credential 1: malformed_delegation" {
			t.Fatalf("%s: got %v %q", name, r.OK, r.Reason)
		}
	}
}

func TestFleetBindingRunsBeforeTheClockSkewAndKeys(t *testing.T) {
	// The digest walk needs only the credentials: no root, no key, and a bad
	// skew setting still report the binding first.
	f := newFlatFleet(t, newFlatParties(t))
	r := VerifyDelegatedChain([]map[string]any{f.g1Other, f.g2, f.leaf}, VerifyDelegatedChainOptions{ClockSkewSeconds: 999})
	if r.Reason != "credential 1: delegation_parent_mismatch" {
		t.Fatalf("got %q", r.Reason)
	}
}

func TestPresentedChainProblemEdges(t *testing.T) {
	p := newFlatParties(t)
	f := newFlatFleet(t, p)
	// A credential that is not an object (null in the list) is malformed
	// where it stands.
	if i, code := presentedChainProblem([]map[string]any{nil, f.g2}); i != 0 || code != ReasonMalformedDelegation {
		t.Fatalf("got (%d, %q)", i, code)
	}
	if i, code := presentedChainProblem([]map[string]any{f.g1, nil, f.leaf}); i != 1 || code != ReasonMalformedDelegation {
		t.Fatalf("got (%d, %q)", i, code)
	}
	// The credential before a digest has no JCS form.
	broken := map[string]any{"n": math.NaN()}
	if i, code := presentedChainProblem([]map[string]any{broken, f.g2}); i != 1 || code != ReasonMalformedDelegation {
		t.Fatalf("got (%d, %q)", i, code)
	}
	// An action whose embedded chain ends at another credential than the one
	// before it.
	if i, code := presentedChainProblem([]map[string]any{f.g1, f.leaf, f.g2}); i != 1 || code != ReasonParentMismatch {
		t.Fatalf("got (%d, %q)", i, code)
	}
	// Credentials with neither binding are read as before. Each comes from
	// a different principal, so the chain revisits none.
	plainB := mustSign(t, p.b, SignOptions{Intent: readIntent(nil)})
	plainC := mustSign(t, p.c, SignOptions{Intent: readIntent(nil)})
	if i, code := presentedChainProblem([]map[string]any{f.g1, plainB, plainC}); i != -1 || code != "" {
		t.Fatalf("got (%d, %q)", i, code)
	}
	// The same principal twice is a cycle, reported where it comes back.
	if i, code := presentedChainProblem([]map[string]any{f.g1, plainB, plainB}); i != 2 || code != "delegation_cycle" {
		t.Fatalf("got (%d, %q)", i, code)
	}
}

func TestFleetReadsACredentialWithoutADigestAsBefore(t *testing.T) {
	// A device's action under a root grant, the original fleet shape.
	p := newFlatParties(t)
	grant, err := EnrollDevice(p.root, EnrollDeviceOptions{DeviceDID: p.a.DID(), Action: "read", Target: "calendar", Resource: flatCAL})
	if err != nil {
		t.Fatal(err)
	}
	action := mustSign(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: grant})
	roots := map[string][]byte{p.root.DID(): p.root.PublicKeyEd25519()}
	if r := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{TrustedRoot: roots, WithoutReplay: true}); !r.OK {
		t.Fatalf("refused: %s", r.Reason)
	}
}

func TestTheSignerRefusesAGrantBackToSomeoneInTheChain(t *testing.T) {
	p := newFlatParties(t)
	c := newFlatChain(t, p)
	// Back to the root, back to an earlier holder, and to the signer itself.
	for _, back := range []string{p.root.DID(), p.a.DID(), p.b.DID()} {
		_, err := p.b.Sign(SignOptions{Intent: grantTo(back, nil), ParentChain: c.bChain})
		wantErrContaining(t, err, "delegation_cycle")
		_, err = p.b.SignPostQuantum(SignOptions{Intent: grantTo(back, nil), ParentChain: c.bChain})
		wantErrContaining(t, err, "delegation_cycle")
	}
	_, err := p.root.Sign(SignOptions{Intent: grantTo(p.root.DID(), nil)})
	wantErrContaining(t, err, "delegation_cycle")
	// Onward to someone new, and the leaf, are still issued.
	mustSign(t, p.b, SignOptions{Intent: grantTo(p.c.DID(), nil), ParentChain: c.bChain})
	mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: c.bChain})
}
