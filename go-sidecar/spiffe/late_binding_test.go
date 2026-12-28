package spiffe_test

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"github.com/vouch-protocol/vouch/go-sidecar/spiffe"
)

// movingClock only moves when told to; a look-up that is slow leaves it at
// `to` seconds after the start.
type movingClock struct {
	start, now time.Time
	to         time.Duration
	asked      int
}

func (c *movingClock) read() time.Time { return c.now }
func (c *movingClock) at(after time.Duration) {
	c.now = c.start.Add(after)
}
func (c *movingClock) lookUp() {
	c.asked++
	if c.to != 0 {
		c.at(c.to)
	}
}

// movingStore moves the clock while it answers, when it is the slow one.
type movingStore struct {
	*movingClock
	slow  bool
	inner *signer.MemoryReplayStore
}

func (s movingStore) CheckAndMark(key string, expiresAt time.Time) (bool, error) {
	if s.slow {
		s.lookUp()
	}
	return s.inner.CheckAndMarkAt(key, expiresAt, s.now)
}

// A workspace binding that ends during the check no longer counts: it is
// judged again before the mark and after the store answers, and it is judged
// after its key was looked up.
func TestAWorkspaceBindingThatEndsDuringTheCheckIsRefused(t *testing.T) {
	for _, slow := range []string{"the key look-up", "the store"} {
		t.Run(slow, func(t *testing.T) {
			start := time.Now().UTC().Truncate(time.Second)
			c := &movingClock{start: start, now: start}
			a := newAgent(t)
			if slow == "the key look-up" {
				// An agent at a domain: its binding is checked with the key
				// looked up at the call.
				a.did, a.vm = "did:web:agent.example", "did:web:agent.example#key-1"
			}
			// The binding counts up to 100 s and 30 s of skew; the credential
			// for 300 s.
			binding, err := spiffe.IssueBindingForID(a.did, a.vm, a.key, peer, spiffe.IssueOptions{Now: start, Lifetime: 100 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			s, err := signer.New(signer.Config{DID: a.did, Ed25519Seed: a.key.Seed(), DefaultExpirySeconds: 300, MLDSAPrivateKey: mldsaTestKey(t)})
			if err != nil {
				t.Fatal(err)
			}
			own := func(string) (ed25519.PublicKey, error) { return a.key.Public().(ed25519.PublicKey), nil }
			// The key is not found while the bindings are built, so it is
			// looked up at each call.
			ready := false
			slowKey := func(did string) (ed25519.PublicKey, error) {
				if !ready {
					return nil, errors.New("not found yet")
				}
				c.lookUp()
				return own(did)
			}
			store := movingStore{movingClock: c, slow: slow == "the store", inner: signer.NewMemoryReplayStore(0)}
			check := func() signer.GuardDecision {
				t.Helper()
				o := spiffe.BindingsOptions{}
				if slow == "the key look-up" {
					o.KeyResolver = slowKey
				}
				// New bindings each time, so the key is looked up at each call.
				ready = false
				held, err := spiffe.NewBindings([]map[string]any{binding}, o)
				if err != nil {
					t.Fatal(err)
				}
				ready = true
				options := []signer.GuardOption{
					signer.WithGuardPeerCheck(held), signer.WithGuardClock(c.read),
					signer.WithGuardReplayStore(store), signer.WithGuardLog(nil),
				}
				if slow == "the key look-up" {
					options = append(options, signer.WithGuardKeyResolver(own))
				}
				g := lateGuard(t, a.did, options...)
				c.at(129 * time.Second)
				cred, err := s.Sign(signer.SignOptions{
					Intent:    map[string]any{"action": "read", "target": "files", "resource": "reports/q3"},
					ValidFrom: start,
				})
				if err != nil {
					t.Fatal(err)
				}
				return check(g, cred, peer, nil)
			}
			c.to = 0
			if d := check(); !d.Allowed {
				t.Fatalf("in time: %+v", d)
			}
			asked := c.asked
			c.to = 135 * time.Second
			d := check()
			if c.asked == asked {
				t.Fatal("nothing was looked up")
			}
			if d.Allowed || d.Reason != signer.GuardReasonUntrustedIssuer || d.Detail != spiffe.DetailBindingInvalid {
				t.Fatalf("ended during the check: %+v", d)
			}
			c.to = 0
			if d := check(); !d.Allowed {
				t.Fatalf("in time again: %+v", d)
			}
		})
	}
}

func lateGuard(t *testing.T, issuer string, options ...signer.GuardOption) *signer.Guard {
	t.Helper()
	doc := map[string]any{
		"version": 1,
		"target":  "files",
		"trust":   map[string]any{"issuers": []any{issuer}},
		"checks":  map[string]any{"revocation": false},
		"rules":   []any{map[string]any{"did": "*", "allow": []any{map[string]any{"action": "*", "target": "*", "resource": "**"}}}},
	}
	raw, _ := json.Marshal(doc)
	p, err := policy.Parse(raw, filepath.Join(t.TempDir(), "test"), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	g, err := p.Guard(options...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}
