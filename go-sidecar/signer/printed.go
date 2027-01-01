package signer

import (
	"encoding/base64"
	"fmt"
	"log/slog"
)

// Printing a value that holds a private key shows its DID and public key
// only, whatever the verb: fmt's %v, %+v, %#v, %s and the rest never print a
// seed or a secret key, and slog logs the same text. Hold a Signer or an
// AgentIdentity by pointer: a copied value, or one kept in an unexported
// field of another struct, prints its raw fields.

// String shows the signer's DID and Ed25519 public key.
func (s *Signer) String() string {
	if s == nil {
		return "Signer(nil)"
	}
	return fmt.Sprintf("Signer(did: %q, publicKey: %s, secret keys: hidden)", s.did, printedKey(s.PublicKeyEd25519()))
}

// GoString is String, for %#v.
func (s *Signer) GoString() string { return s.String() }

// Format prints String for every verb.
func (s *Signer) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, s.String()) }

// String shows the agent's DID and Ed25519 public key.
func (a *AgentIdentity) String() string {
	if a == nil || a.signer == nil {
		return "AgentIdentity(nil)"
	}
	return fmt.Sprintf("AgentIdentity(did: %q, publicKey: %s, secret keys: hidden)", a.DID(), printedKey(a.PublicKey()))
}

// GoString is String, for %#v.
func (a *AgentIdentity) GoString() string { return a.String() }

// Format prints String for every verb.
func (a *AgentIdentity) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, a.String()) }

// String shows the identity's DID and public key. Its Seed is still there to
// save: this only keeps it out of printed text.
func (i Identity) String() string {
	return fmt.Sprintf("Identity(did: %q, publicKey: %s, seed: hidden)", i.DID, printedKey(i.PublicKey))
}

// GoString is String, for %#v.
func (i Identity) GoString() string { return i.String() }

// Format prints String for every verb.
func (i Identity) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, i.String()) }

// LogValue is what slog logs: String.
func (s *Signer) LogValue() slog.Value { return slog.StringValue(s.String()) }

// LogValue is what slog logs: String.
func (a *AgentIdentity) LogValue() slog.Value { return slog.StringValue(a.String()) }

// LogValue is what slog logs: String.
func (i Identity) LogValue() slog.Value { return slog.StringValue(i.String()) }

// String shows the DID a Config is for. Its seed and secret keys are still
// there to open the identity: this only keeps them out of printed text.
func (c Config) String() string {
	return fmt.Sprintf("Config(did: %q, secret keys: hidden)", c.DID)
}

// GoString is String, for %#v.
func (c Config) GoString() string { return c.String() }

// Format prints String for every verb.
func (c Config) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, c.String()) }

// LogValue is what slog logs: String.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

func printedKey(key []byte) string { return base64.StdEncoding.EncodeToString(key) }
