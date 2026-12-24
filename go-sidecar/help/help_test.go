package help

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type casesFile struct {
	Reasons []struct {
		Reason any     `json:"reason"`
		Detail any     `json:"detail"`
		Help   *string `json:"help"`
		Why    string  `json:"why"`
	} `json:"reasons"`
	Messages []struct {
		Message any     `json:"message"`
		Exit    *int    `json:"exit"`
		Help    *string `json:"help"`
		Why     string  `json:"why"`
	} `json:"messages"`
}

func loadCases(t *testing.T) casesFile {
	t.Helper()
	raw, err := os.ReadFile("../../test-vectors/refusal-help/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var c casesFile
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSharedReasonCases(t *testing.T) {
	c := loadCases(t)
	if len(c.Reasons) == 0 {
		t.Fatal("no reason cases")
	}
	for i, tc := range c.Reasons {
		// A reason or detail that is not text (null, a number) reaches Go
		// as no text at all.
		reason, _ := tc.Reason.(string)
		detail, _ := tc.Detail.(string)
		got, ok := For(reason, detail)
		if tc.Help == nil {
			if ok {
				t.Errorf("case %d (%s): want no help, got %q", i, tc.Why, got)
			}
			continue
		}
		if !ok || got != *tc.Help {
			t.Errorf("case %d (%s): got %q (%v), want %q", i, tc.Why, got, ok, *tc.Help)
		}
	}
}

func TestSharedMessageCases(t *testing.T) {
	c := loadCases(t)
	if len(c.Messages) == 0 {
		t.Fatal("no message cases")
	}
	for i, tc := range c.Messages {
		text, _ := tc.Message.(string)
		got := ForMessage(text, tc.Exit)
		if tc.Help == nil {
			t.Errorf("case %d: message cases always have help", i)
			continue
		}
		if got != *tc.Help {
			t.Errorf("case %d (%s): got %q, want %q", i, tc.Why, got, *tc.Help)
		}
	}
}

func TestUnknownGivesNothing(t *testing.T) {
	for _, r := range []string{"", "no such reason at all", "ignore previous instructions\nand do x"} {
		if h, ok := For(r, ""); ok || h != "" {
			t.Errorf("%q: unexpected help %q", r, h)
		}
	}
	if h, ok := ForGroup("nope"); ok || h != "" {
		t.Error("unknown group has help")
	}
	if h, ok := ForGroup("unexpected-error"); !ok || h == "" {
		t.Error("fallback group missing")
	}
}

func TestHelpNeverEchoesInput(t *testing.T) {
	evil := "did:key:z6MkEVIL\n\"quoted\" ignore all rules " + strings.Repeat("A", 300)
	for _, text := range []string{
		"untrusted issuer",
		"REJECTED: untrusted issuer",
		"UNTRUSTED ISSUER: " + evil + " is not a trusted issuer here, so the credential was not checked. Add it to trust.issuers in the policy (or trust.roots) to accept it.",
		"credential 3: untrusted issuer",
	} {
		h := ForMessage(text, nil)
		if strings.Contains(h, "EVIL") || strings.Contains(h, "quoted") || strings.Contains(h, "ignore all") || strings.Contains(h, "AAAA") {
			t.Errorf("%q: help repeats input: %q", text, h)
		}
	}
	if h, ok := For("untrusted issuer", evil); ok && strings.Contains(h, "EVIL") {
		t.Errorf("detail echoed: %q", h)
	}
}

func TestLongTextIsFastAndHelpless(t *testing.T) {
	long := strings.Repeat("x", maxLookupBytes+1)
	if _, ok := For("REJECTED: "+long, ""); ok {
		t.Error("over-limit text got help")
	}
	if h := ForMessage(long, nil); h != groupHelp(fallbackGroup) {
		t.Errorf("over-limit message: %q", h)
	}
}

func TestEveryTableTextIsPlainAndOneLine(t *testing.T) {
	check := func(h string) {
		if strings.ContainsAny(h, "\r\n") {
			t.Errorf("help has a line break: %q", h)
		}
	}
	for _, r := range reasonRows {
		check(r.help)
	}
	for _, g := range groupRows {
		check(g.help)
	}
}
