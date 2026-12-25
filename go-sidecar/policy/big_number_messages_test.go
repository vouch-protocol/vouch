package policy

import (
	"fmt"
	"strings"
	"testing"
)

// A whole number too big for a float64 to hold exactly gets the message
// Python gives: shown as the file wrote it, and out of range where an
// integer goes, never wrapped around into range or called "not an integer".
func TestABigWholeNumberGetsTheSameMessageAsInPython(t *testing.T) {
	base := `{"version": %s, "target": "crm", "trust": {"issuers": ["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"]}%s}`
	maxBytes := func(n string) string { return fmt.Sprintf(`, "credential": {"maxBytes": %s}`, n) }
	robotics := func(n string) string { return fmt.Sprintf(`, "robotics": {"maxItems": %s}`, n) }
	cases := []struct{ version, more, want string }{
		{"99999999999999999999", "", "/version: unsupported version 99999999999999999999; this loader reads version 1"},
		{"-99999999999999999999", "", "/version: unsupported version -99999999999999999999; this loader reads version 1"},
		{"12345678901234567", "", "/version: unsupported version 12345678901234567; this loader reads version 1"},
		{"2", "", "/version: unsupported version 2; this loader reads version 1"},
		{"1.0", "", "/version: unsupported version 1.0; this loader reads version 1"},
		{"1e300", "", "/version: unsupported version 1e+300; this loader reads version 1"},
		{"1", maxBytes("99999999999999999999"), "/credential/maxBytes: must be between 1024 and 4194304"},
		{"1", maxBytes("9223372036854775808"), "/credential/maxBytes: must be between 1024 and 4194304"},
		{"1", maxBytes("18446744073709551617"), "/credential/maxBytes: must be between 1024 and 4194304"},
		{"1", maxBytes("-99999999999999999999"), "/credential/maxBytes: must be between 1024 and 4194304"},
		{"1", maxBytes("2048.0"), "/credential/maxBytes: must be an integer"},
		{"1", maxBytes("1e4"), "/credential/maxBytes: must be an integer"},
		{"1", robotics("99999999999999999999"), "/robotics/maxItems: is above the hard ceiling of"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(fmt.Sprintf(base, c.version, c.more)), "p.json", func(string) string { return "" })
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("version %s%s: got %v, want %q", c.version, c.more, err, c.want)
		}
	}
	// A number in range still works.
	if _, err := Parse([]byte(fmt.Sprintf(base, "1", maxBytes("2048"))), "p.json", func(string) string { return "" }); err != nil {
		t.Fatalf("maxBytes 2048: %v", err)
	}
}
