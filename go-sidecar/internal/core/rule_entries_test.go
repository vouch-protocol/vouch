package core

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// ruleEntries is every rule entry of the newer areas, by name.
var ruleEntries = []struct {
	name string
	run  func(any) ([]byte, error)
}{
	{"accountability", AccountabilityRules},
	{"trail file", TrailFile},
	{"heartbeat", HeartbeatRules},
	{"tool", ToolRules},
	{"transport", TransportRules},
	{"media", MediaRules},
	{"limits", LimitsRules},
	{"identity", IdentityRules},
}

// yesWords are the members of an answer that a caller could act on.
var yesWords = []string{"ok", "valid", "allow", "allowed", "accepted", "verified"}

func holdsAYes(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for _, word := range yesWords {
			if v[word] == true {
				return true
			}
		}
		for _, member := range v {
			if holdsAYes(member) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if holdsAYes(item) {
				return true
			}
		}
	}
	return false
}

// These hold for the finished rules and for a build that does not have a rule
// yet.
func TestARuleWithNothingToWorkOnNeverSaysYes(t *testing.T) {
	for _, entry := range ruleEntries {
		for _, request := range []any{nil, true, []any{}, map[string]any{}, map[string]any{"fn": nil}, map[string]any{"ok": true}} {
			if out, err := entry.run(request); err == nil || out != nil {
				t.Errorf("%s: %v got %s", entry.name, request, out)
			}
		}
		_, err := entry.run(map[string]any{"fn": "no such rule"})
		var refused *Error
		if !errors.As(err, &refused) {
			t.Fatalf("%s: want the core's error, got %v", entry.name, err)
		}
		_, names, found := strings.Cut(refused.Msg, "must be one of: ")
		if !found {
			t.Fatalf("%s: no list of rules in %q", entry.name, refused.Msg)
		}
		for _, name := range strings.Split(names, ", ") {
			out, err := entry.run(map[string]any{"fn": name})
			if err != nil {
				continue
			}
			var answer any
			if err := json.Unmarshal(out, &answer); err != nil || holdsAYes(answer) {
				t.Errorf("%s: %s got %s (%v)", entry.name, name, out, err)
			}
		}
	}
}

func TestARefusedMediaRequestLeavesTheBytesAlone(t *testing.T) {
	sound := []byte("some bytes that stand for a sound")
	for _, request := range []any{nil, map[string]any{}, map[string]any{"fn": "no such rule"}, map[string]any{"fn": "watermarkEmbed", "no such member": true}} {
		for _, data := range [][]byte{nil, {}, sound} {
			before := string(data)
			if out, err := MediaBytes(request, data); err == nil || out != nil {
				t.Errorf("%v got %s", request, out)
			}
			if string(data) != before {
				t.Errorf("%v changed the bytes", request)
			}
		}
	}
}
