package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A policy whose network.replayStore names a Redis store does not build a
// guard with the per-process memory store, as in TypeScript: two servers
// would each remember only their own calls. A shared store passed in code
// builds it.
func TestAGuardForARedisReplayStoreNeedsAStoreInCode(t *testing.T) {
	const did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	load := func(network string) *Policy {
		doc := `{"version":1,"target":"api.example","trust":{"issuers":["` + did + `"]},` + network +
			`"rules":[{"did":"` + did + `","allow":[{"action":"read","target":"api.example","resource":"db/**"}]}]}`
		path := filepath.Join(t.TempDir(), "vouch-policy.json")
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, url := range []string{"redis://:hunter2@cache:6379/0", "rediss://cache:6380", "unix:///run/redis.sock"} {
		p := load(`"network":{"replayStore":"` + url + `"},`)
		if p.GuardPolicy().ReplayStore != url {
			t.Fatalf("GuardPolicy().ReplayStore = %q", p.GuardPolicy().ReplayStore)
		}
		_, err := p.Guard(signer.WithGuardLog(nil))
		if err == nil || !errors.Is(err, signer.ErrGuardPolicy) {
			t.Fatalf("%s: guard built (%v), want a refusal", url, err)
		}
		if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "cache") {
			t.Fatalf("the refusal echoes the URL: %v", err)
		}
		if !strings.Contains(err.Error(), "WithGuardReplayStore") {
			t.Fatalf("the refusal does not say what to do: %v", err)
		}
		// A nil store is the same as no store.
		var none *signer.MemoryReplayStore
		if _, err := p.Guard(signer.WithGuardLog(nil), signer.WithGuardReplayStore(none)); err == nil {
			t.Fatalf("%s: a nil store built the guard", url)
		}
		shared := signer.NewMemoryReplayStore(0)
		if _, err := p.Guard(signer.WithGuardLog(nil), signer.WithGuardReplayStore(shared)); err != nil {
			t.Fatalf("%s: a store in code did not build: %v", url, err)
		}
	}
	for _, network := range []string{``, `"network":{"replayStore":"memory"},`} {
		if _, err := load(network).Guard(signer.WithGuardLog(nil)); err != nil {
			t.Fatalf("memory store %q: %v", network, err)
		}
	}
}
