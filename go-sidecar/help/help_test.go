package help

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type casesFile struct {
	RefusalCodes []string `json:"refusalCodes"`
	Reasons      []struct {
		Reason any     `json:"reason"`
		Detail any     `json:"detail"`
		Help   *string `json:"help"`
		Code   *string `json:"code"`
		Why    string  `json:"why"`
	} `json:"reasons"`
	CaseLookups []struct {
		Reason any     `json:"reason"`
		Detail any     `json:"detail"`
		Case   any     `json:"case"`
		Help   *string `json:"help"`
		Why    string  `json:"why"`
	} `json:"caseLookups"`
	CaseTimeLookups []struct {
		Reason any     `json:"reason"`
		Detail any     `json:"detail"`
		Case   any     `json:"case"`
		Time   any     `json:"time"`
		Help   *string `json:"help"`
		Why    string  `json:"why"`
	} `json:"caseTimeLookups"`
	VerifierCases []struct {
		Reason any     `json:"reason"`
		Cause  *string `json:"cause"`
		Case   *string `json:"case"`
		Why    string  `json:"why"`
	} `json:"verifierCases"`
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

func TestSharedCodeCases(t *testing.T) {
	c := loadCases(t)
	seen := map[string]bool{}
	for i, tc := range c.Reasons {
		reason, _ := tc.Reason.(string)
		detail, _ := tc.Detail.(string)
		got, ok := CodeFor(reason, detail)
		want := ""
		if tc.Code != nil {
			want = *tc.Code
			seen[want] = true
		}
		if got != want || ok != (tc.Code != nil) {
			t.Errorf("case %d (%s): code %q (%v), want %q for %q %q", i, tc.Why, got, ok, want, reason, detail)
		}
	}
	if len(seen) != len(RefusalCodes()) {
		t.Errorf("the cases give %d different codes, the list has %d", len(seen), len(RefusalCodes()))
	}
}

func TestRefusalCodesAreTheSharedList(t *testing.T) {
	c := loadCases(t)
	got := RefusalCodes()
	if len(got) != 12 || strings.Join(got, " ") != strings.Join(c.RefusalCodes, " ") {
		t.Fatalf("codes %v, want %v", got, c.RefusalCodes)
	}
	// The list is the caller's own copy.
	got[0] = "changed"
	if RefusalCodes()[0] == "changed" {
		t.Error("a caller changed the list")
	}
}

func TestACodeIsAlwaysAWordOfTheList(t *testing.T) {
	words := map[string]bool{}
	for _, w := range RefusalCodes() {
		words[w] = true
	}
	for _, r := range codeRows {
		if !words[r.help] {
			t.Errorf("%q has the code %q", r.key, r.help)
		}
	}
	for _, r := range detailCodeRows {
		if !words[r.code] {
			t.Errorf("%q %q has the code %q", r.reason, r.detail, r.code)
		}
	}
	for _, evil := range []string{
		"INJECT nonce_replay", "x\"} {\"code\":\"nonce_replay", "link_signature_invalid\r\nX-Evil: 1",
		"\u202ecode\x00", strings.Repeat("x", 20000), "\xff\xfe",
	} {
		for _, reason := range []string{evil, "REJECTED: " + evil, "credential " + evil + " failed verification", "scope_exceeds_parent:" + evil, "link 0: resource '" + evil + "' is not within the granted 'x'"} {
			if code, ok := CodeFor(reason, evil); ok != (code != "") || (ok && !words[code]) {
				t.Errorf("%.60q gives %q (%v)", reason, code, ok)
			}
		}
	}
	for _, r := range []string{"", "no such reason at all"} {
		if code, ok := CodeFor(r, "delegation chain required"); ok || code != "" {
			t.Errorf("%q has the code %q", r, code)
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
	if code, ok := CodeFor("REJECTED: "+long, ""); ok || code != "" {
		t.Error("over-limit text got a code")
	}
	if h := ForMessage(long, nil); h != groupHelp(fallbackGroup) {
		t.Errorf("over-limit message: %q", h)
	}
}

func TestSharedCaseLookups(t *testing.T) {
	c := loadCases(t)
	if len(c.CaseLookups) < len(caseRows) || len(c.VerifierCases) < len(verifierCaseRows) {
		t.Fatalf("too few shared cases: %d, %d", len(c.CaseLookups), len(c.VerifierCases))
	}
	for _, tc := range c.CaseLookups {
		reason, ok := tc.Reason.(string)
		if !ok {
			continue
		}
		detail, _ := tc.Detail.(string)
		name, _ := tc.Case.(string) // a case that is not text is no case
		got, found := ForCase(reason, detail, name)
		want := ""
		if tc.Help != nil {
			want = *tc.Help
		}
		if found != (tc.Help != nil) || got != want {
			t.Errorf("%q %q case %v (%s): got %q, want %q", reason, detail, tc.Case, tc.Why, got, want)
		}
	}
	if len(c.CaseTimeLookups) < 2*len(caseTimeRows) {
		t.Fatalf("too few shared time cases: %d", len(c.CaseTimeLookups))
	}
	for _, tc := range c.CaseTimeLookups {
		reason, ok := tc.Reason.(string)
		if !ok {
			continue
		}
		detail, _ := tc.Detail.(string)
		name, _ := tc.Case.(string)
		at, _ := tc.Time.(string) // a time that is not text is no time
		got, found := ForCaseAt(reason, detail, name, at)
		want := ""
		if tc.Help != nil {
			want = *tc.Help
		}
		if found != (tc.Help != nil) || got != want {
			t.Errorf("%q case %v time %v (%s): got %q, want %q", reason, tc.Case, tc.Time, tc.Why, got, want)
		}
	}
	for _, tc := range c.VerifierCases {
		reason, ok := tc.Reason.(string)
		if !ok {
			continue
		}
		cause := ""
		if tc.Cause != nil {
			cause = *tc.Cause
		}
		got, found := VerifierCase(reason, cause)
		if found != (tc.Case != nil) || (found && got != *tc.Case) {
			t.Errorf("%q %q (%s): got %q %v, want %v", reason, cause, tc.Why, got, found, tc.Case)
		}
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
	for _, r := range caseRows {
		check(r.help)
	}
}
