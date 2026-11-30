package signer

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"
)

func rootAndDeviceSigners(t *testing.T) (*Signer, *Signer, string, string) {
	t.Helper()
	root, err := GenerateIdentity("root.example")
	if err != nil {
		t.Fatalf("GenerateIdentity root: %v", err)
	}
	device, err := GenerateIdentity("") // did:key
	if err != nil {
		t.Fatalf("GenerateIdentity device: %v", err)
	}
	rootSigner, err := New(Config{DID: root.DID, Ed25519Seed: root.Seed, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatalf("New root: %v", err)
	}
	deviceSigner, err := New(Config{DID: device.DID, Ed25519Seed: device.Seed, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatalf("New device: %v", err)
	}
	return rootSigner, deviceSigner, root.DID, device.DID
}

func signedChain(t *testing.T, root, device *Signer, deviceDID string) (map[string]any, map[string]any) {
	t.Helper()
	grant, err := EnrollDevice(root, EnrollDeviceOptions{
		DeviceDID: deviceDID, Action: "charge", Target: "api.bank", Resource: "https://api.bank/invoices",
	})
	if err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	action, err := device.Sign(SignOptions{
		Action: "charge", Target: "api.bank", Resource: "https://api.bank/invoices/42",
		ParentCredential: grant,
	})
	if err != nil {
		t.Fatalf("Sign (device action): %v", err)
	}
	return grant, action
}

func TestEnrollAndVerifyChain(t *testing.T) {
	root, device, rootDID, deviceDID := rootAndDeviceSigners(t)
	grant, action := signedChain(t, root, device, deviceDID)

	result := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
		TrustedRoots: map[string][]byte{rootDID: root.PublicKeyEd25519()},
	})
	if !result.OK {
		t.Fatalf("expected ok, got reason: %s", result.Reason)
	}
	if result.RootDID != rootDID {
		t.Fatalf("unexpected root did: %s", result.RootDID)
	}
	if result.Leaf.Issuer != deviceDID {
		t.Fatalf("unexpected leaf issuer: %s", result.Leaf.Issuer)
	}
	if result.Leaf.Resource() != "https://api.bank/invoices/42" {
		t.Fatalf("unexpected leaf resource: %s", result.Leaf.Resource())
	}
}

func TestUntrustedRootRejected(t *testing.T) {
	root, device, _, deviceDID := rootAndDeviceSigners(t)
	grant, action := signedChain(t, root, device, deviceDID)

	result := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
		TrustedRoots: map[string][]byte{},
	})
	if result.OK {
		t.Fatal("expected untrusted root to be rejected")
	}
}

func TestWrongDeviceIssuerRejected(t *testing.T) {
	root, _, rootDID, deviceDID := rootAndDeviceSigners(t)
	grant, err := EnrollDevice(root, EnrollDeviceOptions{
		DeviceDID: deviceDID, Action: "charge", Target: "api.bank", Resource: "https://api.bank/invoices",
	})
	if err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}

	impostor, err := GenerateIdentity("")
	if err != nil {
		t.Fatalf("GenerateIdentity impostor: %v", err)
	}
	impostorSigner, err := New(Config{DID: impostor.DID, Ed25519Seed: impostor.Seed, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatalf("New impostor: %v", err)
	}
	// The signer refuses to chain under a grant naming someone else ...
	if _, err := impostorSigner.Sign(SignOptions{
		Action: "charge", Target: "api.bank", Resource: "https://api.bank/invoices/42",
		ParentCredential: grant,
	}); err == nil || !strings.Contains(err.Error(), "delegatee") {
		t.Fatalf("expected a delegatee refusal, got %v", err)
	}
	// ... and the verifier rejects the impostor's credential presented after it.
	action, err := impostorSigner.Sign(SignOptions{
		Action: "charge", Target: "api.bank", Resource: "https://api.bank/invoices/42",
	})
	if err != nil {
		t.Fatalf("Sign impostor: %v", err)
	}

	result := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
		TrustedRoots: map[string][]byte{rootDID: root.PublicKeyEd25519()},
	})
	if result.OK {
		t.Fatal("expected wrong device issuer to be rejected")
	}
}

func TestTamperedActionRejected(t *testing.T) {
	root, device, rootDID, deviceDID := rootAndDeviceSigners(t)
	grant, action := signedChain(t, root, device, deviceDID)
	action["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = "https://api.bank/invoices/evil"

	result := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
		TrustedRoots: map[string][]byte{rootDID: root.PublicKeyEd25519()},
	})
	if result.OK {
		t.Fatal("expected tampered action to be rejected")
	}
}

func TestLeafIntentPolicy(t *testing.T) {
	root, device, rootDID, deviceDID := rootAndDeviceSigners(t)
	grant, action := signedChain(t, root, device, deviceDID)
	roots := map[string][]byte{rootDID: root.PublicKeyEd25519()}

	ok := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
		TrustedRoots: roots, RequireAction: "charge",
	})
	if !ok.OK {
		t.Fatalf("expected charge action to pass policy, reason: %s", ok.Reason)
	}
	bad := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
		TrustedRoots: roots, RequireAction: "refund",
	})
	if bad.OK {
		t.Fatal("expected refund policy to reject a charge action")
	}
}

func TestRevokedDeviceDIDRejected(t *testing.T) {
	root, device, rootDID, deviceDID := rootAndDeviceSigners(t)
	grant, action := signedChain(t, root, device, deviceDID)
	roots := map[string][]byte{rootDID: root.PublicKeyEd25519()}

	before := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{TrustedRoots: roots})
	if !before.OK {
		t.Fatalf("expected valid before revocation, reason: %s", before.Reason)
	}

	after := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
		TrustedRoots: roots,
		Revoked:      func(id string) bool { return id == deviceDID },
	})
	if after.OK {
		t.Fatal("expected revoked device to be rejected")
	}
}

func TestDeviceRegistry(t *testing.T) {
	root, device, rootDID, deviceDID := rootAndDeviceSigners(t)
	grant, action := signedChain(t, root, device, deviceDID)
	roots := map[string][]byte{rootDID: root.PublicKeyEd25519()}

	registry := NewDeviceRegistry()
	registry.Enroll(deviceDID, grant)
	if len(registry.ActiveDevices()) != 1 {
		t.Fatalf("expected 1 active device, got %d", len(registry.ActiveDevices()))
	}

	ok := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
		TrustedRoots: roots, Revoked: registry.IsRevoked,
	})
	if !ok.OK {
		t.Fatalf("expected ok before revoke, reason: %s", ok.Reason)
	}

	registry.Revoke(deviceDID)
	if len(registry.ActiveDevices()) != 0 {
		t.Fatal("expected 0 active devices after revoke")
	}
	after := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
		TrustedRoots: roots, Revoked: registry.IsRevoked,
	})
	if after.OK {
		t.Fatal("expected rejection after revoke")
	}
}

func TestDidKeyLinkResolvesWithoutTrustMap(t *testing.T) {
	root, device, rootDID, deviceDID := rootAndDeviceSigners(t)
	grant, err := EnrollDevice(root, EnrollDeviceOptions{
		DeviceDID: deviceDID, Action: "read", Target: "t", Resource: "https://x/y",
	})
	if err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	action, err := device.Sign(SignOptions{
		Action: "read", Target: "t", Resource: "https://x/y/z", ParentCredential: grant,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Only the root key is supplied; the device link (did:key) resolves offline.
	result := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
		TrustedRoots: map[string][]byte{rootDID: root.PublicKeyEd25519()},
	})
	if !result.OK {
		t.Fatalf("expected did:key link to resolve offline, reason: %s", result.Reason)
	}
}

// ---------------------------------------------------------------------------
// Status: every fleet credential and every grant it embeds
// ---------------------------------------------------------------------------

// heldList is a status list its holder publishes at a URL, and the entry a
// credential carries to point at one bit of it.
type heldList struct {
	holder *Signer
	list   *StatusList
	index  int
	entry  map[string]any
}

func newHeldList(t *testing.T, holder *Signer, url, purpose string) *heldList {
	t.Helper()
	lst, err := NewStatusList(url, purpose, 0)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := lst.AllocateIndex()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := BuildStatusListEntry(BuildStatusListEntryOptions{
		StatusListCredential: url, StatusListIndex: idx, StatusPurpose: purpose,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &heldList{holder: holder, list: lst, index: idx, entry: entry}
}

// signed is the list as its holder (or another signer) publishes it now.
func (h *heldList) signed(t *testing.T, by *Signer) map[string]any {
	t.Helper()
	cred, err := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: h.holder.DID(), StatusList: h.list})
	if err != nil {
		t.Fatal(err)
	}
	out, err := by.AttachProof(cred)
	if err != nil {
		t.Fatal(err)
	}
	return deepCopy(t, out)
}

// publisher serves each held list as it stands at the time of the fetch and
// counts the fetches of each URL.
type publisher struct {
	t       *testing.T
	lists   []*heldList
	fetches map[string]int
}

func newPublisher(t *testing.T, lists ...*heldList) *publisher {
	return &publisher{t: t, lists: lists, fetches: map[string]int{}}
}

func (p *publisher) fetch(url string) (map[string]any, error) {
	p.fetches[url]++
	for _, h := range p.lists {
		if h.list.StatusListID() == url {
			return h.signed(p.t, h.holder), nil
		}
	}
	return nil, errors.New("not found")
}

// statusChain is root -> a, then a's action under the grant; each carries the
// status entry given (nil for none).
func statusChain(t *testing.T, p flatParties, grantStatus, leafStatus map[string]any) []map[string]any {
	t.Helper()
	grant := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600, CredentialStatus: grantStatus})
	leaf := mustSign(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: grant, ValidSeconds: 300, CredentialStatus: leafStatus})
	return []map[string]any{grant, leaf}
}

func wantFleet(t *testing.T, r FleetResult, reason string) {
	t.Helper()
	if reason == "" {
		if !r.OK {
			t.Fatalf("refused: %s", r.Reason)
		}
		return
	}
	if r.OK || r.Reason != reason {
		t.Fatalf("got %v %q, want %q", r.OK, r.Reason, reason)
	}
}

func TestFleetRefusesARevokedLeaf(t *testing.T) {
	p := newFlatParties(t)
	leafList := newHeldList(t, p.a, "https://a.example/status/1", StatusPurposeRevocation)
	creds := statusChain(t, p, nil, leafList.entry)
	pub := newPublisher(t, leafList)
	opts := VerifyDelegatedChainOptions{TrustedRoots: fleetRoots(p.root), StatusFetcher: pub.fetch, WithoutReplay: true}

	wantFleet(t, VerifyDelegatedChain(creds, opts), "")
	if pub.fetches[leafList.list.StatusListID()] != 1 {
		t.Fatalf("the leaf's list was fetched %d times", pub.fetches[leafList.list.StatusListID()])
	}
	_ = leafList.list.Revoke(leafList.index)
	wantFleet(t, VerifyDelegatedChain(creds, opts), "credential 1 failed verification")

	// The status is checked before the revocation predicate, as in the
	// reference.
	revokedToo := opts
	revokedToo.Revoked = func(id string) bool { return id == p.a.DID() }
	wantFleet(t, VerifyDelegatedChain(creds, revokedToo), "credential 1 failed verification")

	// Off the wire, the same verdict.
	wire := []map[string]any{jsonRoundTrip(t, creds[0]), jsonRoundTrip(t, creds[1])}
	wantFleet(t, VerifyDelegatedChain(wire, opts), "credential 1 failed verification")

	// Reinstated, it verifies again.
	_ = leafList.list.Reinstate(leafList.index)
	wantFleet(t, VerifyDelegatedChain(creds, opts), "")
}

func TestFleetRefusesARevokedRootGrant(t *testing.T) {
	p := newFlatParties(t)
	rootList := newHeldList(t, p.root, "https://root.example/status/1", StatusPurposeRevocation)
	creds := statusChain(t, p, rootList.entry, nil)
	opts := VerifyDelegatedChainOptions{TrustedRoots: fleetRoots(p.root), StatusFetcher: newPublisher(t, rootList).fetch, WithoutReplay: true}
	wantFleet(t, VerifyDelegatedChain(creds, opts), "")
	_ = rootList.list.Revoke(rootList.index)
	wantFleet(t, VerifyDelegatedChain(creds, opts), "credential 0 failed verification")
}

func TestFleetChecksTheGrantsALeafEmbeds(t *testing.T) {
	p := newFlatParties(t)
	rootList := newHeldList(t, p.root, "https://root.example/status/1", StatusPurposeRevocation)
	creds := statusChain(t, p, rootList.entry, nil)
	if len(embeddedGrants(creds[1])) != 1 {
		t.Fatal("the leaf does not embed its grant")
	}

	// The grant is checked as credential 0, and again as the grant the leaf
	// embeds, each time against the list as it is fetched.
	pub := newPublisher(t, rootList)
	opts := VerifyDelegatedChainOptions{TrustedRoots: fleetRoots(p.root), StatusFetcher: pub.fetch, WithoutReplay: true}
	wantFleet(t, VerifyDelegatedChain(creds, opts), "")
	if got := pub.fetches[rootList.list.StatusListID()]; got != 2 {
		t.Fatalf("the grant's list was fetched %d times, want 2", got)
	}

	// Revoked after credential 0 was checked: the embedded grant is refused.
	fetches := 0
	opts.StatusFetcher = func(url string) (map[string]any, error) {
		fetches++
		if fetches > 1 {
			_ = rootList.list.Revoke(rootList.index)
		}
		return rootList.signed(t, p.root), nil
	}
	wantFleet(t, VerifyDelegatedChain(creds, opts), "credential 1 failed verification")

	// The embedded grant's list must be signed by the grant's issuer.
	_ = rootList.list.Reinstate(rootList.index)
	statusOpts := StatusCheckOptions{
		Fetch:            func(string) (map[string]any, error) { return rootList.signed(t, p.mallory), nil },
		IssuerKey:        p.a.PublicKeyEd25519(),
		ClockSkewSeconds: 30,
	}
	chainKeys := map[string]ed25519.PublicKey{p.root.DID(): p.root.PublicKeyEd25519()}
	if statusAccepted(creds[1], embeddedGrants(creds[1]), statusOpts, chainKeys, nil, nil, time.Now().UTC()) {
		t.Fatal("an embedded grant's list signed by another key was trusted")
	}
	statusOpts.Fetch = func(string) (map[string]any, error) { return rootList.signed(t, p.root), nil }
	if !statusAccepted(creds[1], embeddedGrants(creds[1]), statusOpts, chainKeys, nil, nil, time.Now().UTC()) {
		t.Fatal("an embedded grant with a good status was refused")
	}
	// A did:key grant issuer's key is read from the DID when no key is given.
	if !statusAccepted(creds[1], embeddedGrants(creds[1]), statusOpts, nil, nil, nil, time.Now().UTC()) {
		t.Fatal("a did:key grant issuer's key was not read from the DID")
	}
}

func TestFleetRefusesAStatusItCannotEstablish(t *testing.T) {
	p := newFlatParties(t)
	leafList := newHeldList(t, p.a, "https://a.example/status/1", StatusPurposeRevocation)
	creds := statusChain(t, p, nil, leafList.entry)
	roots := fleetRoots(p.root)

	// No fetcher: the status cannot be read, so it is not a good status.
	wantFleet(t, VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{TrustedRoots: roots, WithoutReplay: true}),
		"credential 1 failed verification")
	// A fetch that fails.
	failing := func(string) (map[string]any, error) { return nil, errors.New("connection refused") }
	wantFleet(t, VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{TrustedRoots: roots, StatusFetcher: failing, WithoutReplay: true}),
		"credential 1 failed verification")
	// A fetch that returns nothing.
	empty := func(string) (map[string]any, error) { return nil, nil }
	wantFleet(t, VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{TrustedRoots: roots, StatusFetcher: empty, WithoutReplay: true}),
		"credential 1 failed verification")
	// A list signed by someone other than the leaf's issuer.
	forged := func(string) (map[string]any, error) { return leafList.signed(t, p.mallory), nil }
	wantFleet(t, VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{TrustedRoots: roots, StatusFetcher: forged, WithoutReplay: true}),
		"credential 1 failed verification")

	// A chain with no status entry needs no fetcher.
	plain := statusChain(t, p, nil, nil)
	wantFleet(t, VerifyDelegatedChain(plain, VerifyDelegatedChainOptions{TrustedRoots: roots, WithoutReplay: true}), "")
}

func TestFleetRefusesASuspendedLeaf(t *testing.T) {
	p := newFlatParties(t)
	suspension := newHeldList(t, p.a, "https://a.example/status/suspended", StatusPurposeSuspension)
	creds := statusChain(t, p, nil, suspension.entry)
	opts := VerifyDelegatedChainOptions{TrustedRoots: fleetRoots(p.root), StatusFetcher: newPublisher(t, suspension).fetch, WithoutReplay: true}
	wantFleet(t, VerifyDelegatedChain(creds, opts), "")
	_ = suspension.list.Revoke(suspension.index)
	wantFleet(t, VerifyDelegatedChain(creds, opts), "credential 1 failed verification")
}

func TestFleetStatusCheckCanBeTurnedOff(t *testing.T) {
	p := newFlatParties(t)
	rootList := newHeldList(t, p.root, "https://root.example/status/1", StatusPurposeRevocation)
	leafList := newHeldList(t, p.a, "https://a.example/status/1", StatusPurposeRevocation)
	creds := statusChain(t, p, rootList.entry, leafList.entry)
	_ = rootList.list.Revoke(rootList.index)
	_ = leafList.list.Revoke(leafList.index)
	pub := newPublisher(t, rootList, leafList)
	roots := fleetRoots(p.root)

	wantFleet(t, VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{TrustedRoots: roots, StatusFetcher: pub.fetch, WithoutReplay: true}),
		"credential 0 failed verification")
	pub.fetches = map[string]int{}
	off := VerifyDelegatedChainOptions{TrustedRoots: roots, StatusFetcher: pub.fetch, WithoutStatusCheck: true, WithoutReplay: true}
	wantFleet(t, VerifyDelegatedChain(creds, off), "")
	if len(pub.fetches) != 0 {
		t.Fatalf("a list was fetched with the status check off: %v", pub.fetches)
	}
	// Off with no fetcher at all.
	wantFleet(t, VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{TrustedRoots: roots, WithoutStatusCheck: true, WithoutReplay: true}), "")
	// The other checks still run.
	r := VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{
		TrustedRoots: roots, WithoutStatusCheck: true, WithoutReplay: true,
		Revoked: func(id string) bool { return id == p.a.DID() },
	})
	if r.OK || !strings.HasPrefix(r.Reason, "credential 1 issuer ") || !strings.HasSuffix(r.Reason, " is revoked") {
		t.Fatalf("got %v %q", r.OK, r.Reason)
	}
}

// ---------------------------------------------------------------------------
// A post-quantum credential with only an Ed25519 key for its issuer
// ---------------------------------------------------------------------------

func mustSignHybrid(t *testing.T, s *Signer, opts SignOptions) map[string]any {
	t.Helper()
	cred, err := s.SignHybrid(opts)
	if err != nil {
		t.Fatalf("SignHybrid: %v", err)
	}
	return cred
}

func TestFleetSaysAPostQuantumCredentialNeedsItsMLDSA44Key(t *testing.T) {
	p := newFlatParties(t)
	pqGrant := mustSignHybrid(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	leaf := mustSign(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: pqGrant, ValidSeconds: 300})
	wantFleet(t, fleetOf([]map[string]any{pqGrant, leaf}, fleetRoots(p.root)), "credential 0 needs an ML-DSA-44 key")

	// A later credential whose issuer is in the trusted roots too.
	grant := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	pqLeaf := mustSignHybrid(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: grant, ValidSeconds: 300})
	creds := []map[string]any{grant, pqLeaf}
	wantFleet(t, fleetOf(creds, fleetRoots(p.root, p.a)), "credential 1 needs an ML-DSA-44 key")
	// Its key read from its did:key instead: it simply fails.
	wantFleet(t, fleetOf(creds, fleetRoots(p.root)), "credential 1 failed verification")
}

func TestFleetChecksTheWindowBeforeAskingForAnMLDSA44Key(t *testing.T) {
	p := newFlatParties(t)
	roots := fleetRoots(p.root)
	leaf := mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ValidSeconds: 300})
	for name, from := range map[string]time.Time{
		"expired":       time.Now().Add(-2 * time.Hour),
		"not_yet_valid": time.Now().Add(2 * time.Hour),
	} {
		t.Run(name, func(t *testing.T) {
			pqGrant := mustSignHybrid(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidFrom: from, ValidSeconds: 60})
			wantFleet(t, fleetOf([]map[string]any{pqGrant, leaf}, roots), "credential 0 failed verification")
		})
	}
}

func TestFleetAsksForAnMLDSA44KeyOnlyWithAUsableEd25519Key(t *testing.T) {
	root := newTestSigner(t, "did:web:root.example")
	a := didKeySigner(t)
	pqGrant := mustSignHybrid(t, root, SignOptions{Intent: grantTo(a.DID(), nil), ValidSeconds: 3600})
	leaf := mustSign(t, a, SignOptions{Intent: readIntent(nil), ParentCredential: pqGrant, ValidSeconds: 300})
	creds := []map[string]any{pqGrant, leaf}
	wantFleet(t, fleetOf(creds, map[string][]byte{root.DID(): root.PublicKeyEd25519()}), "credential 0 needs an ML-DSA-44 key")
	wantFleet(t, fleetOf(creds, map[string][]byte{root.DID(): root.PublicKeyEd25519()[:31]}), "credential 0 failed verification")
}
