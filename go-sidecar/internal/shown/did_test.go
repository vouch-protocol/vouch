package shown

import (
	"strings"
	"testing"
)

func TestDID(t *testing.T) {
	for _, plain := range []string{"did:web:agent.example.com", "did:key:z6Mk", "did:web:localhost%3A8443:a"} {
		if DID(plain) != plain {
			t.Errorf("%q was not shown", plain)
		}
	}
	for _, strange := range []string{
		"", "agent.example.com", "did:web:evil\n", "did:web:a\x1b[31mRED", "did:web:a b", "did:web:a;ls",
		"did:web:é", "did:web:" + strings.Repeat("a", 201),
	} {
		if DID(strange) != "a DID with unusual characters (not shown)" {
			t.Errorf("%q was shown", strange)
		}
	}
}
