package core

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A secret spliced into a job rule's request must stay one member: text that
// closes the string and adds members of its own is refused before the call.
func TestJobRulesWithSecretTakesOneJSONString(t *testing.T) {
	request := map[string]any{"fn": "job.check"}
	for _, secret := range []string{
		`"00","grantKeys":{"did:web:root.example":"AAAA"}`,
		`"00"}`,
		`"00" "11"`,
		`{"a":"b"}`,
		`"unterminated`,
		`"`,
		``,
	} {
		out, err := JobRulesWithSecret(request, "seed", []byte(secret))
		var fromCore *Error
		if err == nil || errors.As(err, &fromCore) || !strings.Contains(err.Error(), "one JSON string") {
			t.Fatalf("secret %q: want a refusal before the call, got %v (answer %s)", secret, err, out)
		}
	}
	for _, name := range []string{"", `seed","grantKeys`, "seed1", "sé"} {
		_, err := JobRulesWithSecret(request, name, []byte(`"00"`))
		var fromCore *Error
		if err == nil || errors.As(err, &fromCore) || !strings.Contains(err.Error(), "plain ASCII letters") {
			t.Fatalf("name %q: want a refusal before the call, got %v", name, err)
		}
	}
}

// Caller text given as a json.RawMessage goes through encoding/json, which
// refuses text that is more than one JSON value, so no member is added.
func TestRawCredentialTextStaysOneValue(t *testing.T) {
	text := `{"issuer":"did:web:a.example"},"grantKeys":{"did:web:root.example":"AAAA"}`
	if _, err := Marshal(map[string]any{"credential": json.RawMessage(text)}); err == nil {
		t.Fatal("text holding more than one JSON value must not be marshalled")
	}
}
