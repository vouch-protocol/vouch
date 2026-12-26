// The guard's late checks that a host asks for: a DID revocation registry, an
// amount only the tool can say, and why a call's arguments made no resource.

package signer

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// RevocationChecker answers whether a DID is revoked. An error means nobody
// knows, and a guard then refuses. RevocationRegistry is one.
//
// A guard asks in the middle of a check and waits for the answer. ctx ends
// when the guard's fetch budget does, and IsRevoked must return then.
type RevocationChecker interface {
	IsRevoked(ctx context.Context, did string) (bool, error)
}

// WithGuardRevocationRegistry asks a DID revocation registry about the agent,
// then about who gave each grant and who got it, root first, each DID once. It
// is asked for a credential that has verified and passed the freshness and
// epoch checks, before it is marked used. A DID it lists is refused ("credential
// revoked"), and one it cannot say anything of too ("revocation status
// unavailable").
func WithGuardRevocationRegistry(registry RevocationChecker) GuardOption {
	return func(g *Guard) { g.registry = registry }
}

// registryRefusal asks the registry about the issuer and every DID in its
// chain, within the fetch budget: ("", ""), or the reason and the log note.
func (g *Guard) registryRefusal(passport *CredentialPassport) (reason, note string) {
	dids := []string{passport.Issuer}
	seen := map[string]bool{passport.Issuer: true}
	for _, link := range passport.DelegationChain {
		for _, did := range []string{link.Issuer, link.Subject} {
			if did != "" && !seen[did] {
				seen[did] = true
				dids = append(dids, did)
			}
		}
	}
	budget := time.Duration(g.policy.FetchBudget) * time.Second
	deadline := g.wall().Add(budget)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			reason, note = GuardReasonStatusUnavailable, "revocation_unavailable:"+errorName(r)
		}
	}()
	for _, did := range dids {
		if !g.wall().Before(deadline) {
			return GuardReasonStatusUnavailable, "revocation_unavailable:budget"
		}
		revoked, err := g.registry.IsRevoked(ctx, did)
		if err != nil {
			return GuardReasonStatusUnavailable, "revocation_unavailable:" + errorName(err)
		}
		if revoked {
			return GuardReasonRevoked, "issuer_revoked"
		}
	}
	return "", ""
}

// errorName is the name of an error's type for a log note, as the Python guard
// writes the name of an exception's: the type's own name when it reads as one,
// else "Error".
func errorName(problem any) string {
	of := reflect.TypeOf(problem)
	for of != nil && of.Kind() == reflect.Pointer {
		of = of.Elem()
	}
	if of != nil {
		name := of.Name()
		if name != "" {
			name = strings.ToUpper(name[:1]) + name[1:]
		}
		if guardTypeName.MatchString(name) {
			return name
		}
	}
	return "Error"
}

// amountRefusal asks what a call spends and compares it with what the
// credential states.
func amountRefusal(ask func() (float64, error), intent map[string]any) (d GuardDecision, refused bool) {
	cannot := guardDeny(GuardReasonMismatch, GuardDetailCallAmount)
	defer func() {
		if r := recover(); r != nil {
			cannot.Note = errorName(r)
			d, refused = cannot, true
		}
	}()
	amount, err := ask()
	if err != nil {
		cannot.Note = errorName(err)
		return cannot, true
	}
	spends, ok := comparableAmount(amount)
	if !ok {
		return cannot, true
	}
	if stated, ok := comparableAmount(intent["amount"]); !ok || stated != spends {
		return guardDeny(GuardReasonMismatch, GuardDetailAmount), true
	}
	return GuardDecision{}, false
}

// resourceRefusal refuses a call whose arguments made no resource. why is
// "TemplateError: <why>", "WholeNumber: <what to fix>", or a few fixed words.
func resourceRefusal(why string) GuardDecision {
	kind, rest, _ := strings.Cut(why, ": ")
	detail := GuardDetailNotCanonical
	switch {
	case kind == "TemplateError" && rest != "":
		detail = fmt.Sprintf("%s: %s", GuardDetailTemplate, rest)
	case kind == "TemplateError":
		detail = GuardDetailTemplate
	case kind == "WholeNumber" && rest != "":
		detail = GuardDetailNotCanonical + ": " + rest
	}
	d := guardDeny(GuardReasonMismatch, detail)
	d.Note = kind
	return d
}
