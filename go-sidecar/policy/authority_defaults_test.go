package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A partly written authority section takes the tier's defaults for what it
// leaves out, as Python and TypeScript read it: the critical tier still
// checks authority state, so the Go guard (which has no authority source)
// is refused. Only a section that turns both checks off builds.
func TestAPartlyWrittenAuthoritySectionKeepsTheTierDefaults(t *testing.T) {
	for auth, built := range map[string]bool{
		`{}`:                          false,
		`{"enforceEpoch":false}`:      false,
		`{"requireLiveCosign":false}`: false,
		`{"enforceEpoch":false,"requireLiveCosign":false}`: true,
	} {
		doc := `{"version":1,"target":"api.example","trust":{"issuers":["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"]},
"rules":[{"did":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK","allow":[{"action":"read","target":"api.example","resource":"db/**","tier":"critical"}]}],
"freshness":{"tiers":{"critical":{"authority":` + auth + `}}}}`
		path := filepath.Join(t.TempDir(), "vouch-policy.json")
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.Guard(signer.WithGuardLog(nil))
		if (err == nil) != built {
			t.Errorf("authority %s: guard built=%v (%v), want %v", auth, err == nil, err, built)
		}
	}
}
