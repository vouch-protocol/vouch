package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// The vault subcommand lets a program that cannot reach the OS vault itself
// (the TypeScript SDK, whose core runs as WASM) keep an identity's lock there:
//
//	echo '{"fn":"vaultPut","did":"did:key:z6Mk..."}' | vouch-sidecar vault
//
// It reads one JSON request on stdin, runs it in the Rust core, and prints the
// core's answer as one line of JSON on stdout. Only the three vault rules are
// run: vaultPut (make a lock and keep it), vaultGet (give a kept lock back)
// and vaultForget (take it out). The vault is chosen the same way everywhere:
// VOUCH_VAULT, else the macOS Keychain, Windows DPAPI, systemd-creds, or the
// Secret Service. The answer may hold a lock, so it goes only to stdout.

// vaultCommand is the first argument that starts the vault subcommand.
const vaultCommand = "vault"

// maxVaultRequest bounds the request read from stdin.
const maxVaultRequest = 64 * 1024

var vaultRules = map[string]bool{"vaultPut": true, "vaultGet": true, "vaultForget": true}

// runVault answers one vault request and returns the exit code.
func runVault(in io.Reader, out, errOut io.Writer) int {
	answer, err := vaultAnswer(in)
	if err != nil {
		fmt.Fprintln(errOut, "vouch-sidecar vault:", err)
		return 1
	}
	defer clear(answer)
	if _, err := out.Write(append(answer, '\n')); err != nil {
		return 1
	}
	return 0
}

func vaultAnswer(in io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(in, maxVaultRequest+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read the request: %w", err)
	}
	if len(raw) > maxVaultRequest {
		return nil, errors.New("the request is larger than 64 KiB")
	}
	var request map[string]any
	if err := json.Unmarshal(raw, &request); err != nil || request == nil {
		return nil, errors.New("the request is not one JSON object")
	}
	fn, _ := request["fn"].(string)
	if !vaultRules[fn] {
		return nil, errors.New(`"fn" must be vaultPut, vaultGet or vaultForget`)
	}
	return core.IdentityStore(request)
}

// vaultMain runs the vault subcommand when it is asked for, and exits.
func vaultMain(args []string) {
	if len(args) == 0 || args[0] != vaultCommand {
		return
	}
	if len(args) > 1 {
		fmt.Fprintln(os.Stderr, "vouch-sidecar vault: takes no arguments; the request comes on stdin")
		os.Exit(2)
	}
	os.Exit(runVault(os.Stdin, os.Stdout, os.Stderr))
}
