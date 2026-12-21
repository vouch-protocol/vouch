package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// grantEnv names the file with the grant (or grant chain) this sidecar signs
// under. The operator sets it; no request can name another grant then.
const grantEnv = "VOUCH_GRANT"

// maxGrantFileBytes bounds that file: a grant or a grant chain is a small JSON
// document.
const maxGrantFileBytes = 1<<20 + 64<<10

// grantNotTaken refuses a request's own grant while the operator set one, so
// a caller cannot swap the operator's grant for a wider one.
const grantNotTaken = "the operator of this sidecar set the grant it signs under (" + grantEnv + "), so a request " +
	"cannot name another. Leave parentCredential out."

// operatorGrant reads the grant that VOUCH_GRANT names (source), for the
// sidecar's own DID. It is read again for each request, so a new grant needs
// no restart. The texts are the Python SDK's (vouch/_operator_grant.py). They
// name neither the file nor anything in it: the caller reads them. The log
// names the file (whichGrant).
func operatorGrant(source, did string) (parent any, err error) {
	if strings.TrimSpace(source) == "" {
		return nil, errors.New(grantEnv + " is set but empty: give it the path of the grant")
	}
	if text := strings.TrimSpace(source); text[0] == '{' || text[0] == '[' {
		return nil, errors.New(grantEnv + " takes the path of the grant file, not the grant")
	}
	path, err := filepath.Abs(expandHome(source))
	if err != nil {
		return nil, fmt.Errorf("the grant %s names cannot be used: %w", grantEnv, err)
	}
	parent, err = readGrantFile(path)
	if err != nil {
		return nil, fmt.Errorf("the grant %s names cannot be used: %w", grantEnv, err)
	}
	if named := delegateeOf(parent); named != "" && !sameAgent(named, did) {
		return nil, fmt.Errorf("the grant %s names is for %s, and this signs as %s", grantEnv, shownDID(named), did)
	}
	return parent, nil
}

// plainDID is a DID that can stand in a message or a log line as it is.
var plainDID = regexp.MustCompile(`^did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,200}$`)

// shownDID is a DID read from a file, for a message. One with characters no DID
// needs is not repeated.
func shownDID(did string) string {
	if plainDID.MatchString(did) {
		return did
	}
	return "a DID with unusual characters (not shown)"
}

// grantAtStart is why no request can be signed under the grant now, as far as
// an operator can be told early: signing makes the exact check, for each call.
func grantAtStart(source, did string, now time.Time) error {
	parent, err := operatorGrant(source, did)
	if err != nil {
		return err
	}
	chain, ok := parent.([]any)
	if !ok {
		chain = []any{parent}
	}
	for _, one := range chain {
		grant, _ := one.(map[string]any)
		from, _ := grant["validFrom"].(string)
		until, _ := grant["validUntil"].(string)
		if end, err := timefmt.Parse(until); err == nil && now.After(end) {
			return fmt.Errorf("the grant %s names ended at %s. Put a new one in its place", grantEnv, until)
		}
		if start, err := timefmt.Parse(from); err == nil && now.Before(start) {
			return fmt.Errorf("the grant %s names starts at %s", grantEnv, from)
		}
	}
	return nil
}

func readGrantFile(path string) (any, error) {
	// A pipe would be empty the second time, and must not keep a request
	// waiting: it is opened without waiting, then looked at.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, plainFileError(err)
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil {
		return nil, plainFileError(err)
	} else if !info.Mode().IsRegular() {
		return nil, errors.New("it is not a file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxGrantFileBytes+1))
	if err != nil {
		return nil, plainFileError(err)
	}
	if len(raw) > maxGrantFileBytes {
		return nil, errors.New("the file is too large to be a grant or a grant chain")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("it is not UTF-8 text")
	}
	var value any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(string(raw), "\ufeff")), &value); err != nil {
		return nil, errors.New("it is not JSON")
	}
	if grant, ok := value.(map[string]any); ok && len(grant) > 0 {
		return grant, nil
	}
	if chain, ok := value.([]any); ok && len(chain) > 0 {
		return chain, nil
	}
	return nil, errors.New("it is not a grant (a JSON object) or a grant chain (a JSON list)")
}

// plainFileError drops the path a file error repeats.
func plainFileError(err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

// delegateeOf is who a grant (the last one of a chain) is for, or "".
func delegateeOf(parent any) string {
	if chain, ok := parent.([]any); ok && len(chain) > 0 {
		parent = chain[len(chain)-1]
	}
	grant, _ := parent.(map[string]any)
	subject, _ := grant["credentialSubject"].(map[string]any)
	intent, _ := subject["intent"].(map[string]any)
	did, _ := intent["delegatee"].(string)
	return did
}

// sameAgent reports whether two DIDs could name one agent. Letter case is
// ignored, so a did:web written two ways is one agent; signing makes the
// exact check.
func sameAgent(one, other string) bool {
	one, _, _ = strings.Cut(one, "#")
	other, _, _ = strings.Cut(other, "#")
	return strings.EqualFold(one, other)
}

// chainFor is the grant chain to hand the delegatee of made: the grants above
// it, root first, then made. Under the operator's grant the caller never held
// the grants above it.
func chainFor(parent any, made map[string]any) ([]map[string]any, error) {
	grants, err := signer.ParentGrants(parent)
	if err != nil {
		return nil, err
	}
	return signer.GrantChain(grants, made)
}
