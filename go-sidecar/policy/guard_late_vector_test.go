package policy

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"github.com/vouch-protocol/vouch/go-sidecar/spiffe"
)

// The guard's last checks against the shared vectors at test-vectors/guard-late,
// which the Python guard made. The Go guard checks the workspace so far.

type lateCase struct {
	guardCase
	Card      *string `json:"card"`
	Workspace *struct {
		Bindings         []map[string]any `json:"bindings"`
		TrustDomains     []string         `json:"trustDomains"`
		AcceptPresented  bool             `json:"acceptPresented"`
		ClockSkewSeconds int64            `json:"clockSkewSeconds"`
	} `json:"workspace"`
}

// notInGoYet is why a case is left out here, or "".
func (c *lateCase) notInGoYet() string {
	switch {
	case c.Card != nil:
		return "this SDK does not check agent cards yet"
	case listed(c.Can, "registry"):
		return "this SDK asks no DID revocation registry yet"
	case listed(c.Can, "amount"):
		return "this SDK takes the amount with the call, and does not ask for it later"
	}
	return ""
}

func TestGuardLateVector(t *testing.T) {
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
			if why := given.notInGoYet(); why != "" {
				t.Skip(why)
			}
			got, host := decideLate(t, given)
			compareDecision(t, &given.guardCase, got, given.Expect)
			if (host.replay == nil) != (given.Replay == nil) {
				t.Errorf("replay: got %v, want %v", host.replay, given.Replay)
			} else if host.replay != nil && (host.replay.Key != given.Replay.Key || math.Abs(host.replay.ExpiresAt-given.Replay.ExpiresAt) > 0.002) {
				t.Errorf("replay: got %v, want %v", *host.replay, *given.Replay)
			}
			if want := sortedNames(notPinned(t, &given.guardCase, given.Asked)); !reflect.DeepEqual(sortedNames(host.asked), want) {
				t.Errorf("asked for %v, want %v", host.asked, want)
			}
		})
	}
}

// decideLate is what the guard says to a case, and what it asked the host for.
func decideLate(t *testing.T, given *lateCase) (map[string]any, *vectorHost) {
	t.Helper()
	host := &vectorHost{given: &given.guardCase, asked: map[string][]string{}}
	p, err := Parse([]byte(given.Policy), "<vector>", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	line := ""
	options := []signer.GuardOption{
		signer.WithGuardReplayStore(host),
		signer.WithGuardClock(func() time.Time { return given.Now }),
		signer.WithGuardKeyResolver(host.key),
		signer.WithGuardLog(func(text string, _ signer.GuardDecision) { line = text }),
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
	guard, err := p.Guard(options...)
	if err != nil {
		t.Fatal(err)
	}
	plain := map[string]any{}
	for name, value := range given.Call {
		if name != "peerRead" && name != "spiffeBinding" {
			plain[name] = value
		}
	}
	call := vectorCall(t, plain)
	call.PeerRead = given.Call["peerRead"] == true
	call.SpiffeBinding = given.Call["spiffeBinding"]
	d := guard.Check(*given.Credential, call)
	tableHelp(t, given.Name, d)
	return plainValue(t, map[string]any{
		"allowed": d.Allowed, "reason": orNil(d.Reason), "detail": orNil(d.Detail),
		"issuer": orNil(d.Issuer), "ruleId": orNil(d.RuleID), "note": orNil(d.Note), "log": line,
		"passport": passportValue(d.Passport),
	}).(map[string]any), host
}
