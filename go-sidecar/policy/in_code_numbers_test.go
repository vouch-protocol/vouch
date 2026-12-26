package policy

import (
	"math"
	"strings"
	"testing"
)

// A policy built in code, rather than read from a file, can hold numbers a
// file cannot: NaN and the infinities. Each is refused where a number goes, as
// in Python and TypeScript, and never taken for a value in range.
func TestANumberAFileCannotHoldIsRefusedInADocumentBuiltInCode(t *testing.T) {
	base := func() map[string]interface{} {
		return map[string]interface{}{
			"version": 1.0,
			"target":  "crm",
			"trust":   map[string]interface{}{"issuers": []interface{}{"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}},
		}
	}
	tier := func(v float64) map[string]interface{} {
		return map[string]interface{}{"tiers": map[string]interface{}{"sensitive": map[string]interface{}{"trustThreshold": v}}}
	}
	validator := func(key string, v float64) map[string]interface{} {
		return map[string]interface{}{"validator": map[string]interface{}{key: v}}
	}
	cases := []struct {
		name, key string
		value     map[string]interface{}
		want      string
	}{
		{"trustThreshold NaN", "freshness", tier(math.NaN()), "/freshness/tiers/sensitive/trustThreshold: must be a number"},
		{"trustThreshold +Inf", "freshness", tier(math.Inf(1)), "/freshness/tiers/sensitive/trustThreshold: must be between"},
		{"trustThreshold -Inf", "freshness", tier(math.Inf(-1)), "/freshness/tiers/sensitive/trustThreshold: must be between"},
		{"initialTrust NaN", "heartbeat", validator("initialTrust", math.NaN()), "/heartbeat/validator/initialTrust: must be a number"},
		{"decayLambda NaN", "heartbeat", validator("decayLambda", math.NaN()), "/heartbeat/validator/decayLambda: must be a number"},
		{"maxMissed NaN", "heartbeat", validator("maxMissed", math.NaN()), "/heartbeat/validator/maxMissed: must be an integer"},
		{"maxMissed +Inf", "heartbeat", validator("maxMissed", math.Inf(1)), "/heartbeat/validator/maxMissed: must be an integer"},
		{"maxBytes NaN", "credential", map[string]interface{}{"maxBytes": math.NaN()}, "/credential/maxBytes: must be an integer"},
	}
	for _, c := range cases {
		doc := base()
		doc[c.key] = c.value
		_, err := FromDocument(doc, "<memory>", func(string) string { return "" })
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error with %q", c.name, err, c.want)
		}
	}
}
