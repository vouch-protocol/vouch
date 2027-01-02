package policy

import (
	"maps"
	"slices"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/paths"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// PinnedKeys is trust.keys, by DID, as the signer package takes them.
func (p *Policy) PinnedKeys() map[string]signer.GuardKey {
	keys := map[string]signer.GuardKey{}
	if p == nil {
		return keys
	}
	for did, k := range p.Keys {
		keys[did] = signer.GuardKey{Ed25519: k.Ed25519, MLDSA: k.MLDSA, SLHDSA128: k.SLHDSA128}
	}
	return keys
}

// GuardPolicy is what a signer.Guard decides by, from this policy: trust,
// credential limits, the chain rule, revocation, freshness tiers, heartbeat
// vitals services, the hosts it may fetch from and the rules.
func (p *Policy) GuardPolicy() signer.GuardPolicy {
	keys := p.PinnedKeys()
	tiers := map[string]signer.GuardTier{}
	for name, t := range p.Tiers {
		var requireSession *bool
		if t.RequireSession != nil {
			said := *t.RequireSession
			requireSession = &said
		}
		gt := signer.GuardTier{
			RequireSession: requireSession,
			TrustThreshold: t.TrustThreshold,
			StatusMaxAge:   signer.Seconds(t.StatusMaxAge),
		}
		if t.IntentSealMaxAge != nil {
			gt.IntentSealMaxAge = signer.Seconds(*t.IntentSealMaxAge)
		}
		if t.Authority != nil {
			gt.Authority = &signer.GuardAuthority{
				EnforceEpoch:      t.Authority.EnforceEpoch,
				RequireLiveCosign: t.Authority.RequireLiveCosign,
			}
		}
		tiers[name] = gt
	}
	rules := p.Rules
	ruleDIDs := []string{}
	if rules != nil {
		ruleDIDs = slices.AppendSeq(ruleDIDs, maps.Keys(rules.byDID))
		slices.Sort(ruleDIDs)
	}
	out := signer.GuardPolicy{
		Target:                     p.Target,
		Issuers:                    append([]string(nil), p.Issuers...),
		Keys:                       keys,
		Roots:                      append([]string(nil), p.Roots...),
		DelegatesAccepted:          p.DelegatesAccepted(),
		AllowAnyIssuer:             p.AllowAnyIssuer,
		ChainRequired:              p.Chain == "required",
		Revocation:                 p.Revocation,
		MaxLifetime:                p.MaxLifetime,
		MaxPresentationLifetime:    p.MaxPresentationLifetime,
		MaxGrantLifetime:           p.MaxGrantLifetime,
		ClockSkew:                  signer.Seconds(p.ClockSkew),
		RequirePostQuantum:         signer.Bool(p.RequirePostQuantum),
		RequirePostQuantumJobCards: p.RequirePostQuantumJobCards,
		SigningHybrid:              signer.Bool(p.Signing.Hybrid),
		RequireSuites:              append([]string(nil), p.RequireSuites...),
		FetchHosts:                 append([]string(nil), p.Network.FetchHosts...),
		NoDIDResolution:            !p.Network.DIDResolution,
		FetchBudget:                p.Network.FetchBudget,
		MaxBytes:                   p.MaxBytes,
		DefaultTier:                p.DefaultTier,
		Tiers:                      tiers,
		TrustedVitals:              append([]string(nil), p.TrustedVitals...),
		Quorum:                     p.Quorum,
		Rules: func(did, action, target, resource string) (bool, string, string, string) {
			if rules == nil {
				return false, ReasonUnknownDID, "", ""
			}
			d := rules.Check(did, action, target, resource)
			return d.Allow, d.Reason, d.RuleID, d.Tier
		},
		ChainRules: func(did string, chain []string, action, target, resource string) (bool, string, string, string, string) {
			if rules == nil {
				return false, ReasonUnknownDID, "", "", ""
			}
			d := rules.CheckChain(did, chain, action, target, resource)
			return d.Allow, d.Reason, d.RuleID, d.Tier, d.FenceNote()
		},
		RuleDIDs: ruleDIDs,
		StrictestTier: func(own, action, target, resource string, chain []string, defaultTier string) string {
			return rules.StrictestTier(own, action, target, resource, chain, defaultTier)
		},
		Source:      p.Source,
		ReplayStore: p.Network.ReplayStore,
		PolicyText:  string(p.text),
		PolicyFile:  p.policyFile(),
	}
	if list := p.RevokedList(); list != nil {
		list.sayMountedAlone()
		if text, _, err := list.read(); err == nil {
			list.sayStillThere(text)
		}
		out.Revoked = list
	}
	return out
}

// policyFile is the whole path of the policy's file, as the revoked list
// finds it, or "" for a policy built in code.
func (p *Policy) policyFile() string {
	if p.file != "" {
		return p.file
	}
	if p.Source != "" && !strings.HasPrefix(p.Source, "<") {
		return paths.AsWritten(p.Source)
	}
	return ""
}

// Guard builds the guard this policy describes (signer.NewGuard).
func (p *Policy) Guard(opts ...signer.GuardOption) (*signer.Guard, error) {
	if p.Rules == nil || len(p.Rules.byDID) == 0 {
		return nil, newError("the guard has no rules, so it would refuse every call")
	}
	return signer.NewGuard(p.GuardPolicy(), opts...)
}
