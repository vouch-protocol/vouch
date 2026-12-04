// Cross-device identity by per-device keys and delegation (the OSS path).
//
// Mirrors vouch/fleet.py. The private key never travels. Each device mints
// its OWN key locally, and the user's root identity delegates scoped,
// time-bound, revocable authority to that device's DID. A device signs its
// actions with its own key, chained under the root grant. Losing a device
// means revoking one delegation, not rotating the whole identity, and no key
// is ever copied between devices.
package signer

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/attenuation"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

// EnrollDeviceOptions configures EnrollDevice.
type EnrollDeviceOptions struct {
	DeviceDID       string
	Action          string
	Target          string
	Resource        string
	ValidSeconds    int // defaults to 86400 (1 day) if zero
	ReputationScore *int
}

// EnrollDevice issues a delegation grant from the root signer to a device's
// DID. The returned grant authorizes DeviceDID to act within the given scope.
// The device, holding its own key, signs actions with this grant as
// SignOptions.ParentCredential, so each action chains back to the
// root. The root never sees or holds the device's key. A device that passes
// on part of its scope signs a sub-grant with ParentCredential: grant and
// hands on GrantChain([]map[string]any{grant}, sub).
func EnrollDevice(root *Signer, opts EnrollDeviceOptions) (map[string]any, error) {
	validSeconds, err := lifetimeOrDefault(opts.ValidSeconds, 86400)
	if err != nil {
		return nil, err
	}
	intent := map[string]any{
		"action":    opts.Action,
		"target":    opts.Target,
		"resource":  opts.Resource,
		"delegatee": opts.DeviceDID,
	}
	return root.Sign(SignOptions{
		Intent:          intent,
		ValidSeconds:    validSeconds,
		ReputationScore: opts.ReputationScore,
	})
}

// FleetResult is the outcome of verifying a delegated device chain.
type FleetResult struct {
	OK      bool
	Leaf    *CredentialPassport
	RootDID string
	Reason  string
}

// fleetVerifyCredential verifies one credential of a fleet chain. It is
// verifyCredential; tests swap it to show that a chain refused from its
// fields alone verifies no credential and looks up no key.
var fleetVerifyCredential = verifyCredential

// VerifyDelegatedChainOptions configures VerifyDelegatedChain.
type VerifyDelegatedChainOptions struct {
	// TrustedRoots maps an accepted root issuer DID to its public key. The
	// first credential's issuer MUST appear here.
	TrustedRoots map[string][]byte

	// ClockSkewSeconds tolerates clock drift when checking validity windows
	// (default 30 if zero; at most 120).
	ClockSkewSeconds int64

	// Revoked reports whether an identifier (a device DID or a credential id)
	// has been revoked. The chain is rejected if any link's issuer, any
	// credential id, or any grant's delegatee is revoked. Losing a device is
	// handled by revoking its DID here; nil means nothing is revoked.
	Revoked func(identifier string) bool

	// RequireAction, RequireTarget and RequireResource are an optional exact
	// policy on the leaf action's intent: a non-empty value must equal the
	// leaf's intent.action, intent.target or intent.resource. An empty string
	// means no requirement (the Go zero value), so a leaf cannot be required
	// to carry an empty value. The Python reference reads only None as no
	// requirement, so there require_action="" refuses every leaf whose
	// action is not the empty string.
	RequireAction   string
	RequireTarget   string
	RequireResource string

	// StatusFetcher returns each status list credential, by its URL, for the
	// status check. The check is on by default, as in the reference: every
	// credential of the chain, and every grant embedded in a credential's own
	// delegationChain, that carries credentialStatus is checked with the
	// strict status check (CheckCredentialStatus) against a list signed by
	// that credential's issuer. A revoked or suspended one, or one whose
	// status cannot be established, is refused with "credential {i} failed
	// verification". This package fetches nothing over the network: with no
	// StatusFetcher, a credential that carries credentialStatus is refused,
	// as the reference refuses it offline. A caller that already holds the
	// lists passes a fetcher that reads them from a map.
	StatusFetcher StatusListFetcher

	// WithoutStatusCheck turns the status check off for this call (the
	// reference's check_status=False): credentialStatus is not read.
	WithoutStatusCheck bool

	// ReplayStore remembers the leaf (the action credential; grants are never
	// marked) after every chain check passes, so the same action cannot be
	// presented twice. nil means DefaultReplayStore. Leaves valid for longer
	// than 12 hours are not tracked.
	ReplayStore ReplayStore

	// WithoutReplay turns replay protection off for this call.
	WithoutReplay bool
}

// VerifyDelegatedChain verifies a delegation chain from a trusted root down to
// a leaf action. credentials is ordered root-first:
// [rootGrant, ...intermediateGrants, leafAction]. Every credential's Data
// Integrity proof and validity window are checked, each step must be
// authorized by the step before it (the child's issuer is the parent's
// delegatee), the resource may only narrow, and the validity windows must
// nest.
//
// Before any credential is verified or any key is looked up, the credentials
// are checked from their fields alone:
//
//   - every credential is a JSON object (not nil), else "credential {i} is not
//     a JSON object";
//   - every credential is bound to the credential before it
//     (presentedChainProblem), first failure wins: credential 0 carries no
//     parentGrantDigest and no non-empty delegationChain; a later credential
//     with a digest carries the digest of the credential before it
//     (GrantDigest); a later credential with a non-empty delegationChain (an
//     older nested sub-grant, or an action that embeds its chain) ends it with
//     a link whose grant is JCS-equal to the credential before it. The refusal
//     is "credential {i}: delegation_parent_mismatch", or "credential {i}:
//     malformed_delegation" for a digest that is not a string, a
//     delegationChain that is not a list, a digest together with a non-empty
//     delegationChain, or a credential with no JCS form.
//
// A credential with neither binding is read as before.
//
// Then, for each credential in order: it names an issuer, the first issuer is
// a trusted root, the credential verifies ("credential {i} needs an ML-DSA-44
// key" when its issuer's key comes from TrustedRoots and it carries a
// post-quantum proof, else "credential {i} failed verification"), its status
// and the status of every grant it embeds are good (unless
// WithoutStatusCheck), and neither its issuer nor its id is revoked.
func VerifyDelegatedChain(
	credentials []map[string]any,
	opts VerifyDelegatedChainOptions,
) FleetResult {
	if len(credentials) == 0 {
		return FleetResult{OK: false, Reason: "empty chain"}
	}
	for index, cred := range credentials {
		if cred == nil {
			return FleetResult{OK: false, Reason: fmt.Sprintf("credential %d is not a JSON object", index)}
		}
	}
	// Every credential is bound to the one above it: checked from the
	// credentials alone, before any key is looked up.
	if index, code := presentedChainProblem(credentials); index >= 0 {
		return FleetResult{OK: false, Reason: fmt.Sprintf("credential %d: %s", index, code)}
	}
	skew := opts.ClockSkewSeconds
	if skew == 0 {
		skew = 30
	}
	if CheckClockSkew(skew) != nil {
		return FleetResult{OK: false, Reason: "clock skew must be between 0 and 120 seconds"}
	}
	isRevoked := opts.Revoked
	if isRevoked == nil {
		isRevoked = func(string) bool { return false }
	}

	// Grants embedded in a credential's own chain resolve from the trusted
	// roots first (did:key issuers resolve offline).
	chainKeys := make(map[string]ed25519.PublicKey, len(opts.TrustedRoots))
	rootDIDs := make([]string, 0, len(opts.TrustedRoots))
	for did, k := range opts.TrustedRoots {
		chainKeys[did] = ed25519.PublicKey(k)
		rootDIDs = append(rootDIDs, did)
	}
	nowTime := time.Now().UTC()
	now := nowTime.Format(time.RFC3339Nano)

	passports := make([]*CredentialPassport, 0, len(credentials))
	for index, cred := range credentials {
		issuer := issuerOf(cred)
		if issuer == "" {
			return FleetResult{OK: false, Reason: fmt.Sprintf("credential %d has no issuer", index)}
		}

		key, trusted := opts.TrustedRoots[issuer]
		if index == 0 && !trusted {
			return FleetResult{OK: false, Reason: fmt.Sprintf("root issuer %q is not in trusted roots", issuer)}
		}

		var ok bool
		var passport *CredentialPassport
		var err error
		if !trusted {
			if !IsDIDKey(issuer) {
				return FleetResult{OK: false, Reason: fmt.Sprintf("credential %d failed verification", index)}
			}
			key, err = Ed25519FromDIDKey(issuer)
		}
		if err == nil {
			ok, passport, err = fleetVerifyCredential(cred, key, now, skew, chainKeys, rootDIDs)
		}
		if trusted && errors.Is(err, ErrMissingMLDSA44Key) && checkedBeforeProofs(cred, key, nowTime, skew) {
			return FleetResult{OK: false, Reason: fmt.Sprintf("credential %d needs an ML-DSA-44 key", index)}
		}
		if err != nil || !ok || passport == nil {
			return FleetResult{OK: false, Reason: fmt.Sprintf("credential %d failed verification", index)}
		}

		// Status: the credential's own entries, then those of every grant
		// its own delegationChain embeds, each against a list signed by that
		// credential's issuer.
		if !opts.WithoutStatusCheck {
			statusOpts := StatusCheckOptions{
				Fetch:            opts.StatusFetcher,
				IssuerKey:        ed25519.PublicKey(key),
				ClockSkewSeconds: skew,
			}
			if !statusAccepted(cred, embeddedGrants(cred), statusOpts, chainKeys, nil, nil, nowTime) {
				return FleetResult{OK: false, Reason: fmt.Sprintf("credential %d failed verification", index)}
			}
		}

		if isRevoked(passport.Issuer) {
			return FleetResult{OK: false, Reason: fmt.Sprintf("credential %d issuer %q is revoked", index, passport.Issuer)}
		}
		if passport.CredentialID != "" && isRevoked(passport.CredentialID) {
			return FleetResult{OK: false, Reason: fmt.Sprintf("credential %d (%s) is revoked", index, passport.CredentialID)}
		}
		passports = append(passports, passport)
	}

	// Each child is compared against its parent's effective capability
	// (dimensions a grant omits are inherited).
	effective := attenuation.CapabilityView(passports[0].RawCredential, false)
	for i := 0; i < len(passports)-1; i++ {
		parent := passports[i]
		child := passports[i+1]

		delegatee, _ := parent.Intent["delegatee"].(string)
		if delegatee == "" {
			return FleetResult{OK: false, Reason: fmt.Sprintf("link %d (grant by %q) names no delegatee", i, parent.Issuer)}
		}
		if isRevoked(delegatee) {
			return FleetResult{OK: false, Reason: fmt.Sprintf("link %d: delegatee %q is revoked", i, delegatee)}
		}
		if child.Issuer != delegatee {
			return FleetResult{OK: false, Reason: fmt.Sprintf(
				"link %d: child issuer %q is not the delegatee %q the parent authorized", i, child.Issuer, delegatee,
			)}
		}

		// No step may be broader than the one before it on action, target,
		// resource, rate, or policy (the same rule as embedded chains).
		childView := attenuation.CapabilityView(child.RawCredential, false)
		dim := attenuation.NonExpansion(effective, childView)
		effective = attenuation.Inherit(effective, childView)
		if dim != "" {
			return FleetResult{OK: false, Reason: fmt.Sprintf(
				"link %d: %s %v is not within the granted %v", i, dim, child.Intent[dim], parent.Intent[dim],
			)}
		}

		if !windowWithin(child, parent) {
			return FleetResult{OK: false, Reason: fmt.Sprintf("link %d: child validity is outside the grant window", i)}
		}
	}

	leaf := passports[len(passports)-1]
	checks := []struct {
		field    string
		expected string
		actual   string
	}{
		{"action", opts.RequireAction, leaf.Action()},
		{"target", opts.RequireTarget, leaf.Target()},
		{"resource", opts.RequireResource, leaf.Resource()},
	}
	for _, c := range checks {
		if c.expected != "" && c.actual != c.expected {
			return FleetResult{OK: false, Leaf: leaf, Reason: fmt.Sprintf("leaf intent.%s != %q", c.field, c.expected)}
		}
	}

	// Replay (D3): only the leaf, only after every chain check passed.
	if !opts.WithoutReplay {
		if reason := rememberOnce(leaf, opts.ReplayStore, skew, nowTime); reason != "" {
			if reason == "validity window is malformed" || reason == "no proof value to track" {
				reason = "leaf " + reason
			}
			return FleetResult{OK: false, Leaf: leaf, Reason: reason}
		}
	}

	return FleetResult{OK: true, Leaf: leaf, RootDID: passports[0].Issuer}
}

// embeddedGrants returns the grants a credential's own delegationChain
// carries, root first.
func embeddedGrants(credential map[string]any) []map[string]any {
	links, _ := jsonList(subjectOf(credential)["delegationChain"])
	grants := make([]map[string]any, 0, len(links))
	for _, item := range links {
		link, _ := item.(map[string]any)
		if grant, _ := link["parentCredential"].(map[string]any); grant != nil {
			grants = append(grants, grant)
		}
	}
	return grants
}

// checkedBeforeProofs reports whether a credential that carries a
// post-quantum proof, presented with an Ed25519 key from the trusted roots,
// passes every check the reference makes before it reads the proofs, so
// that it is refused there for want of an ML-DSA-44 key: the key is a usable
// Ed25519 key, the validity window holds now, and the subject carries a
// supported vouchVersion and an intent with a non-empty resource. Its shape,
// binding fields and delegation chain pre-filter were checked already.
func checkedBeforeProofs(cred map[string]any, key []byte, now time.Time, skew int64) bool {
	if CheckEd25519PublicKey(key) != nil {
		return false
	}
	validFrom, fromErr := parseISO8601Any(cred["validFrom"])
	validUntil, untilErr := parseISO8601Any(cred["validUntil"])
	if fromErr != nil || untilErr != nil || timefmt.WindowState(now, &validFrom, &validUntil, skew) != timefmt.WindowOK {
		return false
	}
	subject := subjectOf(cred)
	if subject == nil || !vouchVersionSupported(subject["vouchVersion"]) {
		return false
	}
	intent, _ := subject["intent"].(map[string]any)
	resource, _ := intent["resource"].(string)
	return resource != ""
}

func windowWithin(child, parent *CredentialPassport) bool {
	cFrom, err1 := parseISO8601(child.ValidFrom)
	cUntil, err2 := parseISO8601(child.ValidUntil)
	pFrom, err3 := parseISO8601(parent.ValidFrom)
	pUntil, err4 := parseISO8601(parent.ValidUntil)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return false
	}
	return !cFrom.Before(pFrom) && !cUntil.After(pUntil)
}

// DeviceRegistry is a small in-memory record of a root's enrolled and revoked
// devices. Pass Registry.IsRevoked straight to
// VerifyDelegatedChainOptions.Revoked, or back this with your own store (a
// database, a BitstringStatusList) by implementing the same is-revoked
// predicate yourself; this is only the simplest default.
type DeviceRegistry struct {
	enrolled map[string]map[string]any
	revoked  map[string]bool
}

// NewDeviceRegistry creates an empty registry.
func NewDeviceRegistry() *DeviceRegistry {
	return &DeviceRegistry{
		enrolled: make(map[string]map[string]any),
		revoked:  make(map[string]bool),
	}
}

// Enroll records a device as enrolled (optionally keeping its grant).
func (r *DeviceRegistry) Enroll(deviceDID string, grant map[string]any) {
	r.enrolled[deviceDID] = grant
	delete(r.revoked, deviceDID)
}

// Revoke revokes a device. Chains issued by or delegated to it stop
// verifying.
func (r *DeviceRegistry) Revoke(deviceDID string) {
	r.revoked[deviceDID] = true
}

// IsRevoked reports whether identifier has been revoked.
func (r *DeviceRegistry) IsRevoked(identifier string) bool {
	return r.revoked[identifier]
}

// ActiveDevices lists enrolled devices that have not been revoked.
func (r *DeviceRegistry) ActiveDevices() []string {
	out := make([]string, 0, len(r.enrolled))
	for did := range r.enrolled {
		if !r.revoked[did] {
			out = append(out, did)
		}
	}
	return out
}
