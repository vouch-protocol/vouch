// Package shown says which text from a file or a call can stand in a message
// or a log line as it is.
package shown

import "regexp"

var plainDID = regexp.MustCompile(`^did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,200}$`)

// Plain reports whether did is made of plain characters and not too long.
func Plain(did string) bool { return plainDID.MatchString(did) }

// DID is did when it is plain. One with characters no DID needs is not
// repeated: it could change the screen, the log, or a command someone pastes.
func DID(did string) string {
	if Plain(did) {
		return did
	}
	return "a DID with unusual characters (not shown)"
}
