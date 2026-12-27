// Command verify-credential verifies one Vouch credential from a file, trusting
// the one issuer you name and nothing else (Go).
//
// This is the Go counterpart of the few lines the Python and TypeScript READMEs
// show for checking a credential: read the file, hand it to signer.VerifyWith
// with the issuer you trust, print whether it is valid and, when it is not, why.
//
// Run it (from go-sidecar/, after `bash build-native.sh`):
//
//	go run ./examples/verify-credential -issuer "$(vouch whoami)" credential.json
//
// Make a credential to check first:
//
//	vouch init -y
//	vouch sign --json '{"action":"read","target":"reports-api","resource":"reports/q3"}' > credential.json
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main with the streams handed in, so the flow is the same for a person
// at a terminal and for this example's own check.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("verify-credential", flag.ContinueOnError)
	flags.SetOutput(stderr)
	issuer := flags.String("issuer", "", "the one issuer to trust: a did:key or a domain for its did:web")
	quiet := flags.Bool("quiet", false, "print nothing when the credential is valid, so a script can read the exit code")
	flags.Usage = func() {
		fmt.Fprintf(stderr, "usage: verify-credential -issuer DID_OR_DOMAIN CREDENTIAL.json\n\n")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *issuer == "" || flags.NArg() != 1 {
		flags.Usage()
		return 2
	}

	valid, err := verifyFile(flags.Arg(0), *issuer, *quiet, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if !valid {
		return 1
	}
	return 0
}

// verifyFile reads the credential at path and verifies it. It returns false
// when the verifier refused the credential, and an error only for a problem on
// this side: a file that cannot be read, or a verification that could not run.
func verifyFile(path, issuer string, quiet bool, stdout io.Writer) (bool, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}

	// The credentials `vouch init` and `vouch sign` write are one JSON object,
	// so a file wrapped in a JSON list is read as its one credential. Anything
	// else is handed over as it is and the verifier refuses it.
	body := bytes.TrimSpace(text)
	if bytes.HasPrefix(body, []byte("[")) {
		var list []json.RawMessage
		if json.Unmarshal(body, &list) == nil && len(list) == 1 {
			body = bytes.TrimSpace(list[0])
		}
	}
	if !utf8.Valid(body) {
		return false, errors.New("the credential file is not UTF-8 text")
	}

	credential := map[string]any{}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber() // keep every number exactly as it was written
	if err := decoder.Decode(&credential); err != nil {
		return false, fmt.Errorf("%s does not hold one JSON credential: %w", path, err)
	}

	// VerifyWith trusts the one issuer you name. WithTrustedRoot names the DID
	// a delegation chain may start from, and WithPublicKey is the key the
	// issuer's signature is checked with. A did:key carries its own key, read
	// from the DID below; a did:web issuer's key is not fetched here.
	//
	// The credential text goes to the verifier as well, so it decides on
	// exactly the bytes that are in the file. Replay protection is off: this
	// program checks one credential and keeps no memory, so running it twice on
	// the same file gives the same answer. A server that acts on a credential
	// leaves it on.
	outcome, err := signer.VerifyWithOutcome(credential,
		signer.WithTrustedRoot(issuer),
		signer.WithPublicKey(didKey(issuer)),
		signer.WithCredentialText(body),
		signer.WithoutReplayStore(),
	)
	if err != nil {
		if errors.Is(err, signer.ErrNoVerificationKey) {
			return false, fmt.Errorf("no key to check the signature with for %s: "+
				"this example trusts a did:key issuer, whose key it reads from the DID itself", issuer)
		}
		return false, err
	}
	if !outcome.Valid {
		refused(stdout, outcome, issuer)
		return false, nil
	}
	if !quiet {
		report(stdout, outcome.Passport)
	}
	return true, nil
}

// didKey returns the Ed25519 public key a did:key carries, and nil for any
// other DID. A did:key is its own key: nothing has to be fetched to check a
// credential it signed.
func didKey(did string) []byte {
	if !signer.IsDIDKey(did) {
		return nil
	}
	key, err := signer.Ed25519FromDIDKey(did)
	if err != nil {
		return nil
	}
	return key
}

// report prints what a valid credential says, in the order a reader asks it:
// is it valid, who signed it, what does it allow, for how long.
func report(w io.Writer, passport *signer.CredentialPassport) {
	if passport == nil {
		return
	}
	fmt.Fprintln(w, "VALID: the credential verifies, and its issuer is the one you trust")
	fmt.Fprintf(w, "  issuer:  %s\n", passport.Issuer)
	if passport.Sub != "" {
		fmt.Fprintf(w, "  subject: %s\n", passport.Sub)
	}
	if intent := intentLine(passport); intent != "" {
		fmt.Fprintf(w, "  allows:  %s\n", intent)
	}
	if passport.ValidFrom != "" {
		fmt.Fprintf(w, "  valid:   %s to %s\n", passport.ValidFrom, passport.ValidUntil)
	}
}

// intentLine is the action, target and resource the credential's intent names,
// which is what the issuer allowed and nothing more.
func intentLine(passport *signer.CredentialPassport) string {
	parts := make([]string, 0, 3)
	for _, part := range []string{passport.Action(), passport.Target(), passport.Resource()} {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, " ")
}

// refused prints why the credential is not accepted: the verifier's refusal
// text, the fixed code when there is one, and a sentence on what to do next.
func refused(w io.Writer, outcome signer.VerifyOutcome, issuer string) {
	fmt.Fprintln(w, "REFUSED: the credential is not accepted")
	if outcome.Reason != "" {
		fmt.Fprintf(w, "  reason: %s\n", outcome.Reason)
	}
	if outcome.Code != "" {
		fmt.Fprintf(w, "  code:   %s\n", outcome.Code)
	}
	if outcome.Limit != "" {
		fmt.Fprintf(w, "  limit:  %s\n", outcome.Limit)
	}
	if outcome.WindowTime != "" {
		fmt.Fprintf(w, "  signed: %s\n", outcome.WindowTime)
	}
	if text, ok := help.ForCase(outcome.Reason, "", helpCase(outcome)); ok {
		fmt.Fprintf(w, "  next:   %s\n", strings.ReplaceAll(text, "\n", "\n          "))
	}
	fmt.Fprintf(w, "  you trusted: %s\n", issuer)
}

// helpCase is the verifier case that goes with a refusal, such as which check
// failed, when the verifier named one.
func helpCase(outcome signer.VerifyOutcome) string {
	if outcome.Cause == "" {
		return ""
	}
	if name, ok := help.VerifierCase(outcome.Reason, outcome.Cause); ok {
		return name
	}
	return ""
}
