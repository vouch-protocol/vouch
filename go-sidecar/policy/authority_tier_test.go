package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A policy whose tier checks authority state builds no Go guard: the Go
// guard has no authority source, so the tier would allow every call.
func TestAGuardForAnAuthorityTierIsRefused(t *testing.T) {
	doc := `{"version":1,"target":"api.example","trust":{"issuers":["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"]},
"rules":[{"did":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK","allow":[{"action":"read","target":"api.example","resource":"db/**","tier":"critical"}]}],
"freshness":{"tiers":{"critical":{"authority":{"enforceEpoch":true,"requireLiveCosign":true},"statusMaxAge":"5m"}}}}`
	path := filepath.Join(t.TempDir(), "vouch-policy.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if tier := p.Tiers["critical"]; tier.Authority == nil || !tier.Authority.EnforceEpoch || tier.StatusMaxAge != 300 {
		t.Fatalf("tier read as %+v", tier)
	}
	if gt := p.GuardPolicy().Tiers["critical"]; gt.Authority == nil || gt.StatusMaxAge == nil || *gt.StatusMaxAge != 300 {
		t.Fatalf("guard tier %+v", gt)
	}
	_, err = p.Guard(signer.WithGuardLog(nil))
	if err == nil || !errors.Is(err, signer.ErrGuardPolicy) || !strings.Contains(err.Error(), `"critical" checks authority state`) {
		t.Fatalf("guard built: %v", err)
	}
}
