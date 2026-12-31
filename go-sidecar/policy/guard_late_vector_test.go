package policy

import (
	"context"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"github.com/vouch-protocol/vouch/go-sidecar/spiffe"
)

// The guard's last checks against the shared vectors at test-vectors/guard-late,
// which the Python guard made.

type lateCase struct {
	guardCase
	Card      *string `json:"card"`
	SingleUse bool    `json:"singleUse"`
	Workspace *struct {
		Bindings         []map[string]any `json:"bindings"`
		TrustDomains     []string         `json:"trustDomains"`
		AcceptPresented  bool             `json:"acceptPresented"`
		ClockSkewSeconds int64            `json:"clockSkewSeconds"`
	} `json:"workspace"`
}

// LookupError is what a host that cannot say returns: the guard's log note is
// the name of the error's type.
type LookupError struct{ name string }

func (e LookupError) Error() string { return "nobody knows " + e.name }

// vectorRegistry is the case's DID revocation registry.
type vectorRegistry struct{ host *vectorHost }

func (r vectorRegistry) IsRevoked(_ context.Context, did string) (bool, error) {
	answer, err := r.host.get("registry", did)
	if revoked, ok := answer.(bool); ok && err == nil {
		return revoked, nil
	}
	return false, LookupError{did}
}

// vectorAmount is what the tool says the call spends. NaN stands for something
// that is no number.
func (h *vectorHost) amount() (float64, error) {
	answer, err := h.get("amount", "call")
	if err != nil {
		return 0, LookupError{"the amount"}
	}
	if amount, ok := answer.(float64); ok {
		return amount, nil
	}
	return math.NaN(), nil
}

func TestGuardLateVector(t *testing.T) {
	realPQDefaults(t)
	var vector struct {
		Cases []*lateCase `json:"cases"`
	}
	readSharedVector(t, &vector, "guard-late", "vector.json")
	if len(vector.Cases) == 0 {
		t.Fatal("the vector has no cases")
	}
	for _, given := range vector.Cases {
		t.Run(given.Name, func(t *testing.T) {
			forGo(t, given.Languages, given.Why)
			got, host := decideLate(t, given)
			compareDecision(t, &given.guardCase, got, given.Expect)
			compareHost(t, &given.guardCase, host)
		})
	}
}

// compareHost checks what was marked used and what the host was asked for.
func compareHost(t *testing.T, given *guardCase, host *vectorHost) {
	t.Helper()
	if (host.replay == nil) != (given.Replay == nil) {
		t.Errorf("replay: got %v, want %v", host.replay, given.Replay)
	} else if host.replay != nil && (host.replay.Key != given.Replay.Key || math.Abs(host.replay.ExpiresAt-given.Replay.ExpiresAt) > 0.002) {
		t.Errorf("replay: got %v, want %v", *host.replay, *given.Replay)
	}
	if want := sortedNames(notPinned(t, given, given.Asked)); !reflect.DeepEqual(sortedNames(host.asked), want) {
		t.Errorf("asked for %v, want %v", host.asked, want)
	}
}

// decideLate is what the guard says to a case, and what it asked the host for.
func decideLate(t *testing.T, given *lateCase) (map[string]any, *vectorHost) {
	t.Helper()
	host := &vectorHost{given: &given.guardCase, asked: map[string][]string{}, seen: map[string]string{}}
	var options []signer.GuardOption
	if host.can("registry") {
		options = append(options, signer.WithGuardRevocationRegistry(vectorRegistry{host}))
	}
	if w := given.Workspace; w != nil {
		bindings, err := spiffe.NewBindings(w.Bindings, spiffe.BindingsOptions{
			TrustDomains:    w.TrustDomains,
			AcceptPresented: w.AcceptPresented,
			ClockSkew:       time.Duration(w.ClockSkewSeconds) * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		options = append(options, signer.WithGuardPeerCheck(bindings))
	}
	line := ""
	guard := vectorGuard(t, &given.guardCase, host, &line, options...)
	var d signer.GuardDecision
	if given.Card != nil {
		d = guard.CheckAgentCard(*given.Card, given.SingleUse)
	} else {
		plain := map[string]any{}
		for name, value := range given.Call {
			if name != "peerRead" && name != "spiffeBinding" {
				plain[name] = value
			}
		}
		call := vectorCall(t, plain)
		call.PeerRead = given.Call["peerRead"] == true
		call.SpiffeBinding = given.Call["spiffeBinding"]
		if host.can("amount") {
			call.AmountFunc = host.amount
		}
		d = guard.Check(*given.Credential, call)
	}
	tableHelp(t, given.Name, d)
	return decisionValue(t, d, line), host
}
