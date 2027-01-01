// Cross-device identity by per-device keys and delegation (the OSS path).
//
// The chain check runs in the Rust core (vouch_core::fleet). The private key never travels. Each device mints
// its OWN key locally, and the user's root identity delegates scoped,
// time-bound, revocable authority to that device's DID. A device signs its
// actions with its own key, chained under the root grant. Losing a device
// means revoking one delegation, not rotating the whole identity, and no key
// is ever copied between devices.
package signer

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// EnrollDeviceOptions configures EnrollDevice.
type EnrollDeviceOptions struct {
	// DeviceDID is the device's DID. Give the line `vouch whoami --keys`
	// prints on the device instead (AgentIdentity.AgentLine), and the grant
	// names its post-quantum key too.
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
		"action":   opts.Action,
		"target":   opts.Target,
		"resource": opts.Resource,
	}
	if err := NameDelegatee(intent, opts.DeviceDID); err != nil {
		return nil, err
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
	// Limit is the budget a ReasonBudgetExceeded refusal reached
	// (LimitSize or LimitDepth); "" otherwise.
	Limit string
	// Code is one fixed word for a refusal, spelled the same in every
	// language, such as "scope_exceeds_parent" (help.RefusalCodes lists them).
	// "" when the chain was accepted, or when the refusal has no code. It can
	// say more than Reason does, so it is for your own code and your log. Read
	// OK to decide, never the code.
	Code string
}

// fleetRefusal is a refusal with the code its reason has.
func fleetRefusal(reason string) FleetResult {
	code, _ := help.CodeFor(reason, "")
	return FleetResult{OK: false, Reason: reason, Code: code}
}

// VerifyDelegatedChainOptions configures VerifyDelegatedChain.
type VerifyDelegatedChainOptions struct {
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

	// MaxDepth, when set, is the most grants the chain may hold (every
	// credential but the leaf). A longer chain is refused with
	// ReasonBudgetExceeded and Limit LimitDepth before anything is verified.
	// The encoded-size guard (MaxEncodedChainBytes, Limit LimitSize) always
	// applies. A negative value refuses every chain.
	MaxDepth *int

	// TrustedRoot names who may issue the first credential of the chain, with
	// their keys: a map from an accepted root issuer DID to its Ed25519
	// public key. Every Vouch Protocol SDK uses this name (trustedRoot,
	// trusted_root). It is a map because this package fetches nothing: the
	// first credential's issuer must be in it, its credential is checked with
	// that key, and the map also gives the keys of later issuers. Nil or empty
	// trusts nobody, so no chain passes. To check a root with every key its
	// DID document lists, verify an action that carries its chain with
	// VerifyWith and WithDIDDocumentFetcher.
	TrustedRoot map[string][]byte

	// MLDSAKeys pins the ML-DSA public keys (of any level) of the chain's
	// issuers, by DID. A did:key names only the Ed25519 key, so a
	// post-quantum proof is checked with the key pinned here. A pinned key
	// always requires its proof, even with RequirePostQuantum false. A grant
	// may name its delegatee's key (delegateeKeys), and then the root's is the
	// only one to pin: Leaf.KeyNamedBy says whose grant named the leaf's key.
	MLDSAKeys map[string]sign.PublicKey

	// RequirePostQuantum says whether every credential of the chain must
	// carry a post-quantum proof too. nil, the default, means true: an
	// Ed25519-only chain is refused. Set it to Bool(false) to accept
	// Ed25519-only credentials.
	RequirePostQuantum *bool
}

// VerifyDelegatedChain verifies a delegation chain from a trusted root down to
// a leaf action in the Rust core (vouch_core::fleet), the same check every
// SDK runs. credentials is ordered root-first: [rootGrant,
// ...intermediateGrants, leafAction]. Every credential's Data Integrity proof
// and validity window are checked, each step must be authorized by the step
// before it (the child's issuer is the parent's delegatee), no step may be
// broader than the one before it, and the validity windows must nest.
//
// Before anything else, the chain must fit the verifier's budget: its
// encoding at most MaxEncodedChainBytes, and with MaxDepth set, at most that
// many grants (ReasonBudgetExceeded, with Limit naming the limit reached).
//
// Before any credential is verified, every credential must be a JSON object
// ("credential {i} is not a JSON object") bound to the credential before it
// ("credential {i}: delegation_parent_mismatch" or "credential {i}:
// malformed_delegation"). Then, in order: the first issuer is a trusted root,
// each credential verifies ("credential {i} failed verification", or
// "credential {i} needs an ML-DSA key"), its status and the status of
// every grant it embeds are good (unless WithoutStatusCheck), and nothing is
// revoked. This package fetches nothing over the network: the status lists
// come from StatusFetcher.
//
// Replay: only the leaf, only after every chain check passed.
func VerifyDelegatedChain(
	credentials []map[string]any,
	opts VerifyDelegatedChainOptions,
) FleetResult {
	if len(credentials) == 0 {
		return fleetRefusal("empty chain")
	}
	texts := make([]string, len(credentials))
	for index, cred := range credentials {
		if cred == nil {
			return fleetRefusal(fmt.Sprintf("credential %d is not a JSON object", index))
		}
		b, err := core.Marshal(cred)
		if err != nil || core.CheckExactJSON(cred) != nil {
			return fleetRefusal(fmt.Sprintf("credential %d: %s", index, ReasonMalformedDelegation))
		}
		texts[index] = string(b)
	}
	// The budget comes first: nothing is checked, asked or fetched for a
	// chain over it.
	if opts.MaxDepth != nil && (*opts.MaxDepth < 0 || len(credentials)-1 > *opts.MaxDepth) {
		refused := fleetRefusal(ReasonBudgetExceeded)
		refused.Limit = LimitDepth
		return refused
	}
	size := 2 + len(texts) - 1 // the brackets and the commas of the list
	for _, text := range texts {
		size += len(text)
	}
	if size > MaxEncodedChainBytes {
		refused := fleetRefusal(ReasonBudgetExceeded)
		refused.Limit = LimitSize
		return refused
	}
	credentialsJSON, err := core.Marshal(texts)
	if err != nil {
		return fleetRefusal(err.Error())
	}

	// Every credential is bound to the one above it: checked from the
	// credentials alone, before the revocation callback is asked anything.
	if index, code := presentedChainProblem(credentials); index >= 0 {
		return fleetRefusal(fmt.Sprintf("credential %d: %s", index, code))
	}

	skew := opts.ClockSkewSeconds
	if skew == 0 {
		skew = 30
	}
	if CheckClockSkew(skew) != nil {
		return fleetRefusal("clock skew must be between 0 and 120 seconds")
	}

	// Revocation: the host's callback answers for each identifier the core
	// asks about.
	revoked := []string{}
	if opts.Revoked != nil {
		if answer, err := core.FleetRevocationCandidates(credentialsJSON); err == nil {
			var candidates []string
			if json.Unmarshal(answer, &candidates) == nil {
				for _, id := range candidates {
					if opts.Revoked(id) {
						revoked = append(revoked, id)
					}
				}
			}
		}
	}
	roots := make(map[string]string, len(opts.TrustedRoot))
	for did, key := range opts.TrustedRoot {
		roots[did] = base64.StdEncoding.EncodeToString(key)
	}
	options := map[string]any{
		"clockSkewSeconds":   skew,
		"revoked":            revoked,
		"checkStatus":        !opts.WithoutStatusCheck,
		"mldsaKeys":          MLDSAKeysText(opts.MLDSAKeys),
		"requirePostQuantum": pqdefault.Resolve(opts.RequirePostQuantum),
	}
	if opts.MaxDepth != nil {
		options["maxDepth"] = *opts.MaxDepth
	}
	lists := map[string]any{}
	if !opts.WithoutStatusCheck {
		if opts.StatusFetcher != nil {
			for _, cred := range credentials {
				for _, url := range statusListURLs(cred) {
					if _, done := lists[url]; done {
						continue
					}
					// A list with no exact reading counts as not fetched.
					if list, err := opts.StatusFetcher(url); err == nil && list != nil && core.CheckExactJSON(list) == nil {
						lists[url] = list
					}
				}
			}
		}
		options["statusLists"] = lists
	}
	for name, value := range map[string]string{
		"requireAction":   opts.RequireAction,
		"requireTarget":   opts.RequireTarget,
		"requireResource": opts.RequireResource,
	} {
		if value != "" {
			options[name] = value
		}
	}
	// Read once everything above was asked and fetched, since that takes time.
	options["nowIso"] = formatProtocolTime(wallClock())
	answer, err := core.FleetVerify(credentialsJSON, roots, options)
	if err != nil {
		return fleetRefusal(err.Error())
	}
	var result struct {
		OK      bool           `json:"ok"`
		Reason  *string        `json:"reason"`
		Leaf    map[string]any `json:"leaf"`
		RootDID *string        `json:"rootDid"`
		Limit   string         `json:"limit"`
		Code    string         `json:"code"`

		KeyNamedBy string `json:"keyNamedBy"`
	}
	if err := json.Unmarshal(answer, &result); err != nil {
		return fleetRefusal(err.Error())
	}
	var leaf *CredentialPassport
	if result.Leaf != nil {
		leaf = passportOf(credentials[len(credentials)-1])
		// Who named the leaf's key, when it is known from a grant alone.
		leaf.KeyNamedBy = result.KeyNamedBy
	}
	if !result.OK {
		reason := "the chain did not verify"
		if result.Reason != nil {
			reason = *result.Reason
		}
		limit := ""
		if reason == ReasonBudgetExceeded {
			limit = result.Limit
		}
		// The core's own code, which can say why a credential did not verify.
		refused := fleetRefusal(reason)
		refused.Leaf, refused.Limit = leaf, limit
		if result.Code != "" {
			refused.Code = result.Code
		}
		return refused
	}

	if !opts.WithoutReplay {
		if reason := rememberOnce(leaf, opts.ReplayStore, skew, wallClock); reason != "" {
			if reason == "validity window is malformed" || reason == "no proof value to track" {
				reason = "leaf " + reason
			}
			refused := fleetRefusal(reason)
			refused.Leaf = leaf
			return refused
		}
		// The store takes time too: a grant above the leaf that ended while
		// it answered no longer counts, and neither does a status list the
		// chain was checked with (what checking it now would say).
		now := wallClock().UTC()
		for _, credential := range credentials {
			if hasEnded(credential, skew, now) {
				return FleetResult{OK: false, Leaf: leaf, Reason: reasonExpired}
			}
		}
		ends := statusEnds(lists, skew)
		for index, credential := range credentials {
			if listEnded(statusListURLs(credential), ends, now) {
				return FleetResult{OK: false, Leaf: leaf, Reason: fmt.Sprintf("credential %d failed verification", index)}
			}
		}
	}
	root := ""
	if result.RootDID != nil {
		root = *result.RootDID
	}
	return FleetResult{OK: true, Leaf: leaf, RootDID: root}
}

// statusListURLs returns the status list URLs of a credential and of every
// grant its own delegationChain embeds.
func statusListURLs(credential map[string]any) []string {
	var urls []string
	add := func(c map[string]any) {
		var entries []any
		switch s := c["credentialStatus"].(type) {
		case map[string]any:
			entries = []any{s}
		case []any:
			entries = s
		}
		for _, e := range entries {
			entry, _ := e.(map[string]any)
			if url, ok := entry["statusListCredential"].(string); ok && url != "" {
				urls = append(urls, url)
			}
		}
	}
	add(credential)
	links, _ := jsonList(subjectOf(credential)["delegationChain"])
	for _, item := range links {
		link, _ := item.(map[string]any)
		if grant, _ := link["parentCredential"].(map[string]any); grant != nil {
			add(grant)
		}
	}
	return urls
}

// passportOf reads a credential that has verified into a passport.
func passportOf(credential map[string]any) *CredentialPassport {
	subject := subjectOf(credential)
	intent, _ := subject["intent"].(map[string]any)
	var rep *int
	if f, ok := subject["reputationScore"].(float64); ok {
		v := int(f)
		rep = &v
	}
	var chain []DelegationLink
	links, _ := jsonList(subject["delegationChain"])
	for _, item := range links {
		link, _ := item.(map[string]any)
		g, _ := link["parentCredential"].(map[string]any)
		if g == nil {
			continue
		}
		gi, _ := subjectOf(g)["intent"].(map[string]any)
		chain = append(chain, DelegationLink{
			Issuer:           issuerOf(g),
			Subject:          asString(gi["delegatee"]),
			Intent:           gi,
			ValidFrom:        asString(g["validFrom"]),
			ValidUntil:       asString(g["validUntil"]),
			ParentProofValue: proofBinding(g),
		})
	}
	return &CredentialPassport{
		Sub:               asString(subject["id"]),
		Issuer:            issuerOf(credential),
		ValidFrom:         asString(credential["validFrom"]),
		ValidUntil:        asString(credential["validUntil"]),
		CredentialID:      asString(credential["id"]),
		Intent:            intent,
		ReputationScore:   rep,
		DelegationChain:   chain,
		RawCredential:     credential,
		ParentGrantDigest: asString(subject[ParentGrantDigestField]),
	}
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

// listEnded reports whether one of urls names a status list in ends (url ->
// last moment it counts) that no longer counts at now.
func listEnded(urls []string, ends map[string]time.Time, now time.Time) bool {
	for _, url := range urls {
		if end, there := ends[url]; there && now.After(end) {
			return true
		}
	}
	return false
}
