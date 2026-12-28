package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/paths"
)

// keyEnv is the one place the environment names the signing key. --key takes
// the same forms and wins over it.
const keyEnv = "VOUCH_KEY"

// The kinds of key a --key or VOUCH_KEY value names.
const (
	specFile      = "file"      // a key file on disk
	specKMS       = "kms"       // kms:aws:<key> or kms:gcp:<key version>
	specInline    = "inline"    // a private Multikey or a key file given as the value itself
	specEphemeral = "ephemeral" // ephemeral or ephemeral:<domain>, a key for this run only
)

// keyringRemoved is why VOUCH_KEY=keyring:<did> is refused, the same words as
// the Rust core and the Python SDK.
const keyringRemoved = "VOUCH_KEY=keyring:<did> was removed in release 5.0: a saved " +
	"identity now stays in ~/.vouch/keys, and its lock is kept in the OS vault (the macOS " +
	"Keychain, Windows DPAPI, or the TPM or Secret Service on Linux). Unset VOUCH_KEY to use " +
	"the identity `vouch init` saved, or run `vouch init` to make one"

// keySpec is what a --key or VOUCH_KEY value names. For specKMS the cloud key ("aws:..." or "gcp:..."), for
// specEphemeral the domain or "", and for the others the path or the text.
type keySpec struct {
	kind  string
	value string
}

// parseKeySpec reads one --key or VOUCH_KEY value, with the same forms and
// texts as the Python reader (vouch/key_source.py). from names where it came
// from in the errors ("VOUCH_KEY" or "--key"). An error never echoes the value,
// which may be a secret.
func parseKeySpec(value, from string) (keySpec, error) {
	text := strings.TrimSpace(value)
	switch {
	case text == "":
		return keySpec{}, fmt.Errorf("%s is empty", from)
	case text == "ephemeral":
		return keySpec{kind: specEphemeral}, nil
	case strings.HasPrefix(text, "ephemeral:"):
		domain := strings.TrimSpace(strings.TrimPrefix(text, "ephemeral:"))
		if domain == "" {
			return keySpec{}, fmt.Errorf("%s=ephemeral: needs a domain after the colon", from)
		}
		return keySpec{kind: specEphemeral, value: domain}, nil
	case strings.HasPrefix(text, "keyring:"):
		return keySpec{}, errors.New(keyringRemoved)
	case strings.HasPrefix(text, "kms:"):
		provider, ref, _ := strings.Cut(strings.TrimPrefix(text, "kms:"), ":")
		if (provider != "aws" && provider != "gcp") || ref == "" {
			return keySpec{}, fmt.Errorf("%s=kms: needs kms:aws:<key-arn> or kms:gcp:<resource>", from)
		}
		return keySpec{kind: specKMS, value: provider + ":" + ref}, nil
	case strings.HasPrefix(text, "{"):
		return keySpec{kind: specInline, value: text}, nil
	case strings.HasPrefix(text, "z") && !strings.ContainsRune(text, os.PathSeparator) && !exists(text):
		return keySpec{kind: specInline, value: text}, nil
	}
	return keySpec{kind: specFile, value: expandHome(text)}, nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// expandHome reads a leading ~ in a path the way Python's os.path.expanduser
// does, for VOUCH_KEY and VOUCH_GRANT.
func expandHome(path string) string {
	full, err := paths.ExpandHome(path)
	if err != nil {
		return path
	}
	return full
}

// removedEnv lists the settings release 4.0 removed from the sidecar, in the
// order they are checked, with what to use instead. The key names and texts
// are the Python reader's (REMOVED_KEY_ENVS in vouch/key_source.py).
var removedEnv = []struct{ name, instead string }{
	{"VOUCH_PRIVATE_KEY", "VOUCH_KEY (the key inline, or a file path)"},
	{"VOUCH_ED25519_SEED", "VOUCH_KEY (a private Multikey inline, or a file path)"},
	{"VOUCH_PRIVATE_SEED", "VOUCH_KEY (a private Multikey inline, or a file path)"},
	{"VOUCH_KEYSTORE", "VOUCH_KEY with a file path"},
	{"VOUCH_SIDECAR_KMS", "VOUCH_KEY=kms:aws:<key-arn> or kms:gcp:<resource>"},
	{"VOUCH_AUTO_IDENTITY", "VOUCH_KEY=ephemeral or ephemeral:<domain>"},
	{"VOUCH_AUTO_IDENTITY_DOMAIN", "VOUCH_KEY=ephemeral:<domain>"},
	{"VOUCH_KEY_PASSWORD", "VOUCH_KEY_PASSPHRASE"},
	{"VOUCH_SIDECAR_DEFAULT_VALIDITY", "signing.defaultValidity in the policy file"},
	{"VOUCH_SIDECAR_MAX_VALIDITY", "signing.maxValidity in the policy file"},
	{"VOUCH_CONSENT_MODE", "signing.consent in the policy file"},
}

// checkRemovedEnv refuses a removed setting that is still set, by name, so it
// is never silently ignored. Every one of them is dropped from the
// environment first, since some carry secrets.
func checkRemovedEnv() error {
	var found error
	for _, old := range removedEnv {
		if os.Getenv(old.name) != "" && found == nil {
			found = errors.New(old.name + " was removed in release 4.0: use " + old.instead)
		}
		os.Unsetenv(old.name)
	}
	return found
}
