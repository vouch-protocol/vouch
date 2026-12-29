package signer

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestSavedAgentIdentityOpensAgain(t *testing.T) {
	for _, name := range []string{"VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE"} {
		// Setenv puts the value back after the test; the variable is then unset.
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	t.Setenv("VOUCH_DIR", t.TempDir())
	if _, err := LoadAgentIdentity(Config{UseSaved: true}); err == nil {
		t.Fatal("nothing saved must be an error")
	}
	first, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	fakeVault(t)
	if _, err := first.Save("", ""); err != nil {
		t.Fatal(err)
	}
	// Without a seed or UseSaved nothing opens, so a lost seed never falls
	// back to the saved identity.
	for _, cfg := range []Config{{}, {DID: first.DID()}} {
		if agent, err := LoadAgentIdentity(cfg); err == nil || agent != nil || !strings.Contains(err.Error(), "UseSaved") {
			t.Fatal("a Config with no seed must not open the saved identity", err)
		}
	}
	if _, err := LoadAgentIdentity(Config{UseSaved: true, DID: first.DID(), Ed25519Seed: make([]byte, 32)}); err == nil {
		t.Fatal("a seed and UseSaved together must be an error")
	}
	if _, err := New(Config{UseSaved: true, DID: first.DID(), Ed25519Seed: make([]byte, 32)}); err == nil {
		t.Fatal("New must refuse UseSaved")
	}
	t.Setenv("VOUCH_DIR", t.TempDir())
	me, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := me.Save("pass", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAgentIdentity(Config{UseSaved: true}); err == nil {
		t.Fatal("a locked identity needs the passphrase")
	}
	t.Setenv("VOUCH_KEY_PASSPHRASE", "wrong")
	if _, err := LoadAgentIdentity(Config{UseSaved: true}); err == nil {
		t.Fatal("a wrong passphrase must be an error")
	}
	t.Setenv("VOUCH_KEY_PASSPHRASE", "pass")
	again, err := LoadAgentIdentity(Config{UseSaved: true})
	if err != nil {
		t.Fatal(err)
	}
	if again.DID() != me.DID() || !again.PublicKey().Equal(me.PublicKey()) {
		t.Fatal("another identity opened")
	}
	if _, err := LoadAgentIdentity(Config{UseSaved: true, DID: "did:web:other.example"}); err == nil {
		t.Fatal("another DID must never be opened")
	}
	other, _ := NewAgentIdentity("")
	if _, err := other.Save("pass", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAgentIdentity(Config{UseSaved: true}); err == nil {
		t.Fatal("several saved and none chosen must be an error")
	}
	if chosen, err := LoadAgentIdentity(Config{UseSaved: true, DID: me.DID()}); err != nil || chosen.DID() != me.DID() {
		t.Fatal("the chosen identity did not open", err)
	}
}

func TestAgentIdentityFromBackend(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	did, err := DIDKeyFromEd25519(public)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(input []byte) []byte { return ed25519.Sign(private, input) }
	held, err := AgentIdentityFromBackend(did, public, sign)
	if err != nil {
		t.Fatal(err)
	}
	intent := SignOptions{Action: "read", Target: "files", Resource: "a"}
	credential, err := held.Sign(intent)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, err := held.Verify(credential); err != nil || !outcome.Valid {
		t.Fatal("what it signs must verify", outcome.Reason, err)
	}
	if _, err := held.Save("", ""); err == nil {
		t.Fatal("it cannot be saved")
	}
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	for name, bad := range map[string]func([]byte) []byte{
		"another key": func(input []byte) []byte { return ed25519.Sign(stranger, input) },
		"nothing":     func([]byte) []byte { return nil },
		"zeros":       func([]byte) []byte { return make([]byte, 64) },
	} {
		wrong, err := AgentIdentityFromBackend(did, public, bad)
		if err != nil {
			t.Fatal(name, err)
		}
		if _, err := wrong.Sign(intent); err == nil {
			t.Fatal(name, "must be refused")
		}
	}
	strangerPublic := stranger.Public().(ed25519.PublicKey)
	if _, err := AgentIdentityFromBackend(did, strangerPublic, sign); err == nil {
		t.Fatal("a did:key of another key must be refused")
	}
	if _, err := AgentIdentityFromBackend(did, public[:31], sign); err == nil {
		t.Fatal("a short key must be refused")
	}
}

func TestCheckStructureOnly(t *testing.T) {
	agent, _ := NewAgentIdentity("")
	credential, err := agent.Sign(SignOptions{Action: "read", Target: "files", Resource: "a"})
	if err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(credential)
	if outcome, _ := CheckStructureOnly(credential, "a"); !outcome.Valid || outcome.Passport != nil {
		t.Fatal("a good shape", outcome.Reason)
	}
	// The signature is not looked at, so a changed target still has a good shape.
	if outcome, _ := CheckStructureOnly(strings.Replace(string(text), "files", "other", 1), ""); !outcome.Valid {
		t.Fatal("shape only", outcome.Reason)
	}
	for _, bad := range []any{"not json", "[]", `{"a":1,"a":2}`, "{}", string(text) + "{}"} {
		if outcome, _ := CheckStructureOnly(bad, ""); outcome.Valid {
			t.Fatal("must be refused", bad)
		}
	}
	if outcome, _ := CheckStructureOnly(credential, "b"); outcome.Valid {
		t.Fatal("another resource must be refused")
	}
}
