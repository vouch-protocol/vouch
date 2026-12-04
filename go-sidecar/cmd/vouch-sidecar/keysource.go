package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// keyEnv is the one place the environment names the signing key. --key takes
// the same forms and wins over it.
const keyEnv = "VOUCH_KEY"

// The kinds of key a --key or VOUCH_KEY value names.
const (
	specFile      = "file"      // a key file on disk
	specKeyring   = "keyring"   // keyring:<did>, the key file kept in the OS keyring
	specKMS       = "kms"       // kms:aws:<key> or kms:gcp:<key version>
	specInline    = "inline"    // a private Multikey or a key file given as the value itself
	specEphemeral = "ephemeral" // ephemeral or ephemeral:<domain>, a key for this run only
)

// keySpec is what a --key or VOUCH_KEY value names. For specKeyring the value
// is the DID, for specKMS the cloud key ("aws:..." or "gcp:..."), for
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
	case strings.HasPrefix(text, keyringPrefix):
		did := strings.TrimSpace(strings.TrimPrefix(text, keyringPrefix))
		if !strings.HasPrefix(did, "did:") {
			return keySpec{}, fmt.Errorf("%s=keyring: needs a DID, like keyring:did:web:a.example", from)
		}
		return keySpec{kind: specKeyring, value: did}, nil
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

// expandHome turns a leading "~/" into the home folder, as Python's
// os.path.expanduser does for VOUCH_KEY.
func expandHome(path string) string {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return home + strings.TrimPrefix(path, "~")
}

// removedEnv lists the settings release 4.0 removed from the sidecar, in the
// order they are checked, with what to use instead. The key names and texts
// are the Python reader's (REMOVED_KEY_ENVS in vouch/key_source.py).
var removedEnv = []struct{ name, instead string }{
	{"VOUCH_PRIVATE_KEY", "VOUCH_KEY (the key inline, or a file path)"},
	{"VOUCH_ED25519_SEED", "VOUCH_KEY (a private Multikey inline, or a file path)"},
	{"VOUCH_PRIVATE_SEED", "VOUCH_KEY (a private Multikey inline, or a file path)"},
	{"VOUCH_KEYSTORE", "VOUCH_KEY=keyring:<did> or a file path"},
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
