package signer

import (
	"crypto/ed25519"
	"fmt"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// AuthorityFacts is what your server knows about a caller's authority right
// now. Leave out what you do not know.
type AuthorityFacts struct {
	// LastSeenEpoch is the highest authority epoch this verifier has learned.
	LastSeenEpoch *int64
	// CurrentStatus is the authority's current status.
	CurrentStatus string
	// LiveCosignOK says whether a live co-sign came with the call and verified.
	LiveCosignOK *bool
	// State is the AuthorityState attached to the call, as an object or its
	// JSON text.
	State any
	// TrustedAuthorities is {authority DID: key}; a nil key is taken from a
	// did:key. With it, State must verify under one of them and match the live
	// pass's authorityStateDigest.
	TrustedAuthorities map[string]ed25519.PublicKey
	// AuthorityChecking names the ML-DSA keys of those authorities: a state
	// carries both signatures (new in 5.1.0).
	AuthorityChecking
	// LivePassEpoch is the epoch the live pass was made under, when you know it
	// from elsewhere.
	LivePassEpoch *int64
	// Equivocations are the equivocation proofs you hold. One that holds for
	// the caller, or for any DID in its delegation chain, refuses every tier.
	Equivocations []any
	// EquivocationKeys is {DID: key} for chain members whose key is not in
	// their DID.
	EquivocationKeys map[string]ed25519.PublicKey
}

// AuthoritySource answers for a verified issuer and the call's live pass (nil
// when none came). An error, or no facts, refuses the call. An
// *AuthorityEpochs is one; AuthoritySourceFunc makes one of a function.
type AuthoritySource interface {
	Facts(issuer string, livePass any) (*AuthorityFacts, error)
}

// AuthoritySourceFunc is a function that answers as an AuthoritySource.
type AuthoritySourceFunc func(issuer string, livePass any) (*AuthorityFacts, error)

// Facts calls f.
func (f AuthoritySourceFunc) Facts(issuer string, livePass any) (*AuthorityFacts, error) {
	return f(issuer, livePass)
}

// RevocableAuthoritySource is an AuthoritySource that can leave out what some
// authorities said. The guard asks for it without every authority on its own
// revoked list, so a revoked authority's epochs never count. An
// *AuthorityEpochs is one. A source of your own that keeps an AuthorityEpochs
// inside can pass the call on to it.
type RevocableAuthoritySource interface {
	AuthoritySource
	WithoutRevoked(isRevoked func(did string) bool) AuthoritySource
}

// WithGuardAuthority asks source whether the authority behind each call still
// stands (new in sidecar 1.0.0). A policy tier that checks the authority
// epoch or asks for a live co-sign needs it. Without WithGuardEpochs, grant
// epochs come from the source: from its Epoch method when it has one (as an
// *AuthorityEpochs does), else from its LastSeenEpoch when a tier checks the
// epoch. What an authority on the guard's revoked list said does not count
// when the source is an *AuthorityEpochs, or a RevocableAuthoritySource with
// no Epoch method of its own. A source of yours with its own Epoch method
// answers grant epochs as it is.
func WithGuardAuthority(source AuthoritySource) GuardOption {
	return func(g *Guard) { g.authority = source }
}

// authorityThatCounts is source without what an authority on this server's
// own revoked list said, when source can leave it out.
func authorityThatCounts(source AuthoritySource, listed revokedReading) AuthoritySource {
	revocable, ok := source.(RevocableAuthoritySource)
	if !ok || !listed.there {
		return source
	}
	return revocable.WithoutRevoked(func(did string) bool {
		return listed.names(map[string]any{"issuer": did})
	})
}

// sourceEpochs is the epochs an authority source knows.
type sourceEpochs struct{ source AuthoritySource }

func (s sourceEpochs) Epoch(did string) (int64, bool, error) {
	facts, err := s.source.Facts(did, nil)
	if err != nil {
		return 0, false, err
	}
	if facts == nil || facts.LastSeenEpoch == nil {
		return 0, false, nil
	}
	return *facts.LastSeenEpoch, true, nil
}

// authorityAnswer is what the source said for one call, kept so that the check
// after the look-ups judges the same facts again at a later time.
type authorityAnswer struct {
	facts map[string]any
}

// authorityRefusal is step 8's authority part: the source answers, the core
// decides. It returns ("", "") when the call may go on.
func (g *Guard) authorityRefusal(tier string, call GuardCall, passport *CredentialPassport, verifiedKey ed25519.PublicKey, listed revokedReading, answer *authorityAnswer) (reason, note string) {
	if g.authority == nil {
		return "", ""
	}
	defer func() {
		if r := recover(); r != nil {
			reason, note = GuardReasonAuthorityNotFresh, "the authority source failed"
		}
	}()
	livePass := call.LivePass
	if list, ok := livePass.([]any); ok && len(list) > 0 {
		livePass = list[0]
	}
	if answer.facts == nil {
		facts, err := authorityThatCounts(g.authority, listed).Facts(passport.Issuer, livePass)
		if err != nil {
			return GuardReasonAuthorityNotFresh, fmt.Sprintf("%T", err)
		}
		if facts == nil {
			return GuardReasonAuthorityNotFresh, "the authority source gave no answer"
		}
		if answer.facts, err = facts.request(); err != nil {
			return GuardReasonAuthorityNotFresh, cutTo(err.Error(), 120)
		}
	}
	settings, _ := g.policy.tierSettings(tier)
	var rule GuardAuthority
	if settings.Authority != nil {
		rule = *settings.Authority
	}
	chain := []map[string]any{}
	for _, link := range passport.DelegationChain {
		chain = append(chain, map[string]any{"issuer": link.Issuer, "subject": link.Subject})
	}
	var issuerKey any
	if text := keyText(verifiedKey); text != "" {
		issuerKey = text
	}
	request := map[string]any{
		"tier":              tier,
		"enforceEpoch":      rule.EnforceEpoch,
		"requireLiveCosign": rule.RequireLiveCosign,
		"livePass":          livePass,
		"issuer":            passport.Issuer,
		"issuerKey":         issuerKey,
		"chain":             chain,
		"facts":             answer.facts,
		"now":               formatProtocolTime(g.now()),
		"clockSkewSeconds":  g.skew,
	}
	if listed.there {
		request["revokedList"] = listed.text
	}
	said, err := core.GuardAuthorityRefusal(request)
	if err != nil {
		return GuardReasonAuthorityNotFresh, cutTo(err.Error(), 120)
	}
	var out struct {
		Refusal *struct {
			Reason string `json:"reason"`
			Note   string `json:"note"`
		} `json:"refusal"`
	}
	if err := core.Into(said, &out); err != nil {
		return GuardReasonAuthorityNotFresh, cutTo(err.Error(), 120)
	}
	if out.Refusal == nil {
		return "", ""
	}
	return out.Refusal.Reason, out.Refusal.Note
}

// request is the facts as the core reads them.
func (f *AuthorityFacts) request() (map[string]any, error) {
	out := map[string]any{"lastSeenEpoch": f.LastSeenEpoch, "liveCosignOk": f.LiveCosignOK, "livePassEpoch": f.LivePassEpoch}
	if f.CurrentStatus != "" {
		out["currentStatus"] = f.CurrentStatus
	}
	switch state := f.State.(type) {
	case []byte:
		out["state"] = string(state)
	default:
		out["state"] = state
	}
	if f.TrustedAuthorities != nil {
		keys, err := TrustedAuthorityKeys(f.TrustedAuthorities, nil)
		if err != nil {
			return nil, err
		}
		out["trustedAuthorities"] = trustedJSON(keys, f.MLDSAKeys)
	}
	out["requirePostQuantum"] = pqdefault.Resolve(f.RequirePostQuantum)
	if f.Equivocations != nil {
		out["equivocations"] = f.Equivocations
	}
	if f.EquivocationKeys != nil {
		keys := map[string]any{}
		for did, key := range f.EquivocationKeys {
			if text := keyText(key); text != "" {
				keys[did] = text
			}
		}
		out["equivocationKeys"] = keys
	}
	return out, nil
}
