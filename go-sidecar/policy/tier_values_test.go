package policy

import "testing"

// A tier the policy leaves partly written takes the shared defaults for the
// rest (trustThreshold 0.5 / 0.75 / 0.9, statusMaxAge 30d / 1d / 1h), and a
// written "0s" stays exactly zero all the way to the guard.
func TestTierDefaultsAndExplicitZeros(t *testing.T) {
	doc := `{"version":1,"target":"api.example","trust":{"issuers":["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"]},
"heartbeat":{"trustedValidators":["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"]},
"credential":{"clockSkew":"0s"},
"freshness":{"tiers":{"critical":{"requireSession":true,"statusMaxAge":"0s","intentSealMaxAge":"60s"},"sensitive":{"intentSealMaxAge":null}}}}`
	p, err := Parse([]byte(doc), "test", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		threshold float64
		maxAge    int64
		seal      int64 // -1: none
	}{
		"routine":   {0.5, 30 * 86400, -1},
		"sensitive": {0.75, 86400, -1},
		"critical":  {0.9, 0, 60},
	}
	gp := p.GuardPolicy()
	for name, w := range want {
		tier := p.Tiers[name]
		if tier.TrustThreshold != w.threshold || tier.StatusMaxAge != w.maxAge {
			t.Errorf("%s: threshold %v statusMaxAge %d, want %v %d", name, tier.TrustThreshold, tier.StatusMaxAge, w.threshold, w.maxAge)
		}
		gt := gp.Tiers[name]
		if gt.TrustThreshold != w.threshold || gt.StatusMaxAge == nil || *gt.StatusMaxAge != w.maxAge {
			t.Errorf("%s: guard tier %+v", name, gt)
		}
		if (gt.IntentSealMaxAge == nil) != (w.seal < 0) || (gt.IntentSealMaxAge != nil && *gt.IntentSealMaxAge != w.seal) {
			t.Errorf("%s: guard intentSealMaxAge %v, want %d", name, gt.IntentSealMaxAge, w.seal)
		}
	}
	if gp.ClockSkew == nil || *gp.ClockSkew != 0 {
		t.Errorf("clockSkew 0s reached the guard as %v", gp.ClockSkew)
	}
}
