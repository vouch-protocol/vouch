package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// The operating system's keyring as a key store: --key keyring:<did> reads
// the Multikey key file saved for <did> (macOS Keychain, the Secret Service on
// Linux through secret-tool, Windows Credential Manager). The key never
// touches the disk in the clear.
//
// An entry is saved under the service "vouch-protocol" and the account <did>,
// as Python's keyring package saves it for vouch.keystore.KeyringKeyStore, so
// an identity the Python SDK keeps in the keyring, or one
// `vouch keys convert <file> --to-keyring` saved, is read here.

const keyringPrefix = "keyring:"

// keyFromKeyring is the key source /health reports for a keyring key.
const keyFromKeyring = "keyring"

// keyringService is the service every entry is saved under; the account is
// the DID.
const keyringService = "vouch-protocol"

var keyringDIDPattern = regexp.MustCompile(`^did:[a-z0-9]+:[A-Za-z0-9._:%/#-]+$`)

// maxKeyringDID bounds the DID a keyring lookup names.
const maxKeyringDID = 2048

// keyringReader reads one keyring entry. Tests swap it.
var keyringReader = readOSKeyring

// keyringTimeout bounds one keyring lookup (an unlock prompt included).
const keyringTimeout = 2 * time.Minute

// identityFromKeyring loads the key file saved in the keyring for keyDID.
func identityFromKeyring(keyDID, did string) (identity, error) {
	if len(keyDID) > maxKeyringDID || !keyringDIDPattern.MatchString(keyDID) {
		return identity{}, errors.New("--key keyring:<did> needs a DID, for example keyring:did:web:agent.example.com")
	}
	if did != "" && did != keyDID {
		return identity{}, fmt.Errorf("--key names %s, but --did is %s", keyDID, shownDID(did))
	}
	text, err := keyringReader(keyringService, keyDID)
	if err != nil {
		return identity{}, fmt.Errorf("cannot read the keyring entry for %s: %w", keyDID, err)
	}
	id, err := parseKeyFile([]byte(text))
	if err != nil {
		return identity{}, fmt.Errorf("the keyring entry for %s: %w", keyDID, err)
	}
	if id.did != keyDID {
		return identity{}, fmt.Errorf("the keyring entry for %s holds the key of %s", keyDID, shownDID(id.did))
	}
	id.source = keyFromKeyring
	return id, nil
}

// readOSKeyring reads an entry from this machine's keyring.
func readOSKeyring(service, account string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), keyringTimeout)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		return keyringCommand(ctx, "security", "find-generic-password", "-s", service, "-a", account, "-w")
	case "windows":
		return readWindowsCredential(service, account)
	default:
		return keyringCommand(ctx, "secret-tool", "lookup", "service", service, "username", account)
	}
}

// keyringCommand runs a keyring tool and returns what it prints. The names it
// is given are arguments, never shell text.
func keyringCommand(ctx context.Context, tool string, args ...string) (string, error) {
	path, err := exec.LookPath(tool)
	if err != nil {
		return "", fmt.Errorf("%s is not installed, so the keyring cannot be read", tool)
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", errors.New("the keyring did not answer in time")
		}
		return "", errors.New("no such entry, or the keyring is locked")
	}
	text := strings.TrimRight(stdout.String(), "\r\n")
	if text == "" {
		return "", errors.New("no such entry")
	}
	return text, nil
}
