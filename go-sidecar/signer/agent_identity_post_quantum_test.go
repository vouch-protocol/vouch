package signer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type savedKeyFile struct {
	Keys []struct {
		Alg       string `json:"alg"`
		PublicKey string `json:"public_key"`
	} `json:"keys"`
}

// documentOfSaved is the DID document of an identity, made from the public keys
// its saved file holds and from nothing in memory.
func documentOfSaved(t *testing.T, did, ed25519Multikey, file string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var saved savedKeyFile
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	for _, key := range saved.Keys {
		if key.Alg != "ML-DSA-44" {
			continue
		}
		method := func(id, value string) map[string]any {
			return map[string]any{"id": did + id, "type": "Multikey", "controller": did, "publicKeyMultibase": value}
		}
		return map[string]any{
			"id":                 did,
			"verificationMethod": []any{method("#key-1", ed25519Multikey), method("#key-2", key.PublicKey)},
			"assertionMethod":    []any{did + "#key-1", did + "#key-2"},
		}
	}
	t.Fatal("the saved identity holds no ML-DSA-44 key")
	return nil
}

func TestSavedPostQuantumKeyIsTheOneThatSigns(t *testing.T) {
	realPQDefaults(t)
	for _, name := range []string{"VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	folder := t.TempDir()
	t.Setenv("VOUCH_DIR", folder)
	fakeVault(t)
	made, err := NewAgentIdentity("agent.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := made.Save("", ""); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadAgentIdentity(Config{UseSaved: true})
	if err != nil {
		t.Fatal(err)
	}
	multikey, err := EncodeEd25519Public(loaded.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(folder, "keys", "*.json"))
	if len(files) != 1 {
		t.Fatal("one saved file expected", files)
	}
	document := documentOfSaved(t, loaded.DID(), multikey, files[0])
	options := []VerifyOption{
		WithDIDDocumentFetcher(func(string) (map[string]any, error) { return document, nil }),
		WithRequirePostQuantum(true),
		WithoutReplayStore(),
	}
	intent := SignOptions{Intent: map[string]any{"action": "read", "target": "files", "resource": "a"}}
	for name, agent := range map[string]*AgentIdentity{"as made": made, "as loaded": loaded} {
		credential, err := agent.Signer().SignPostQuantum(intent)
		if err != nil {
			t.Fatal(name, err)
		}
		outcome, err := VerifyWithOutcome(credential, options...)
		if err != nil || !outcome.Valid {
			t.Fatal(name, "must verify against the saved key", outcome.Reason, err)
		}
		text, _ := json.Marshal(credential)
		var changed map[string]any
		if err := json.Unmarshal([]byte(strings.ReplaceAll(string(text), `"files"`, `"other"`)), &changed); err != nil {
			t.Fatal(err)
		}
		if outcome, _ := VerifyWithOutcome(changed, options...); outcome.Valid {
			t.Fatal(name, "a changed credential must be refused")
		}
	}
	// Another identity's saved key must not verify it.
	stranger, _ := NewAgentIdentity("agent.example.com")
	credential, err := stranger.Signer().SignPostQuantum(intent)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, _ := VerifyWithOutcome(credential, options...); outcome.Valid {
		t.Fatal("another key must be refused")
	}
}

// The saved-identity vector: an identity that opens with a post-quantum key
// signs with it, and one that opens without refuses and says how to add one.
func TestSavedIdentityVectorPostQuantum(t *testing.T) {
	raw, err := os.ReadFile("../../test-vectors/saved-identity/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Scenarios []struct {
			Name  string `json:"name"`
			Files []struct {
				Path, Text, Link string
				Mode             uint32
			} `json:"files"`
			Env    map[string]string `json:"env"`
			DID    *string           `json:"did"`
			Expect struct {
				DID     string `json:"did"`
				MLDSA44 bool   `json:"mldsa"`
			} `json:"expect"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	signed, refused := 0, 0
	for _, scenario := range vector.Scenarios {
		if scenario.Expect.DID == "" {
			continue
		}
		t.Run(scenario.Name, func(t *testing.T) {
			for _, entry := range os.Environ() {
				if name, _, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "VOUCH_") {
					t.Setenv(name, "")
					os.Unsetenv(name)
				}
			}
			home := t.TempDir()
			t.Setenv("HOME", home)
			for _, file := range scenario.Files {
				path := filepath.Join(home, file.Path)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if file.Link != "" {
					if err := os.Symlink(file.Link, path); err != nil {
						t.Fatal(err)
					}
					continue
				}
				if err := os.WriteFile(path, []byte(file.Text), os.FileMode(file.Mode)); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, os.FileMode(file.Mode)); err != nil {
					t.Fatal(err)
				}
			}
			for name, value := range scenario.Env {
				t.Setenv(name, value)
			}
			config := Config{UseSaved: true}
			if scenario.DID != nil {
				config.DID = *scenario.DID
			}
			agent, err := LoadAgentIdentity(config)
			if err != nil {
				t.Fatal(err)
			}
			if agent.DID() != scenario.Expect.DID {
				t.Fatal("another identity opened")
			}
			intent := SignOptions{Intent: map[string]any{"action": "read", "target": "files", "resource": "a"}}
			_, err = agent.Signer().SignPostQuantum(intent)
			if scenario.Expect.MLDSA44 {
				if err != nil {
					t.Fatal(err)
				}
				signed++
				return
			}
			if err == nil || !strings.Contains(err.Error(), "--add-post-quantum-key") {
				t.Fatal("must refuse and say how to add one", err)
			}
			if _, err := agent.Signer().AttachProofSet(map[string]any{}); err == nil {
				t.Fatal("a proof set must be refused")
			}
			if _, err := agent.Signer().AttachHybridProof(map[string]any{}); err == nil {
				t.Fatal("a hybrid proof must be refused")
			}
			if _, err := agent.Signer().SignToken(SignRequest{}); err == nil {
				t.Fatal("a composite JWS needs a key the identity does not hold")
			}
			if _, err := agent.Signer().PublicKeyMLDSAMultikey(); err == nil {
				t.Fatal("no post-quantum key to publish")
			}
			refused++
		})
	}
	if signed == 0 || refused == 0 {
		t.Fatal("the vector must hold both", signed, refused)
	}
}

// An identity opened from a seed alone holds no post-quantum key, so a
// post-quantum signature is refused with the command that adds one, never
// signed with a random key nobody can check.
func TestSeedOnlyIdentityRefusesPostQuantum(t *testing.T) {
	made, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	agent, err := LoadAgentIdentity(Config{DID: made.DID, Ed25519Seed: made.Seed})
	if err != nil {
		t.Fatal(err)
	}
	intent := SignOptions{Intent: map[string]any{"action": "read", "target": "files", "resource": "a"}}
	if _, err := agent.Signer().SignPostQuantum(intent); err == nil || !strings.Contains(err.Error(), "--add-post-quantum-key") {
		t.Fatal("must refuse and say how to add a post-quantum key", err)
	}
}
