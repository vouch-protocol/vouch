package signer

import (
	"errors"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// Why a server's own revoked list ("vouch revoke") refuses a credential, as
// VerifyOutcome.Reason.
const (
	// RevokedAgent: the issuer, or anyone above it in the delegation chain, is
	// on the list.
	RevokedAgent = "revoked_here:agent"
	// RevokedGrant: the credential, or a grant it was signed under, is on the
	// list.
	RevokedGrant = "revoked_here:grant"
	// RevokedListUnavailable: the list cannot be used, so everything is
	// refused.
	RevokedListUnavailable = "revoked_list_unavailable"
)

// GuardRevokedList is a server's own list of revoked agents and grants
// (policy.RevokedList reads the file). Read gives its text, and whether there
// is a list at all. A guard asks for every call; an error refuses the call.
type GuardRevokedList interface {
	Read() (text string, listed bool, err error)
}

// revokedReading is one reading of a guard's revoked list. The text of one
// that cannot be read is empty: no list, which refuses the call.
type revokedReading struct {
	text    string
	there   bool
	problem string
}

func readRevokedList(list GuardRevokedList) revokedReading {
	if list == nil {
		return revokedReading{}
	}
	text, there, err := list.Read()
	if err != nil {
		return revokedReading{there: true, problem: err.Error()}
	}
	return revokedReading{text: text, there: there}
}

// names says whether the list names a signer of one of the credentials, or
// cannot be used.
func (r revokedReading) names(credentials ...map[string]any) bool {
	if !r.there {
		return false
	}
	found, _, err := RevokedMatch(r.text, credentials...)
	return err != nil || found != ""
}

// WithRevokedList refuses what a revoked list names. text is the list's own
// text; everything is refused when it is not such a list.
func WithRevokedList(text string) VerifyOption {
	return func(c *verifyConfig) { c.revokedList = &text }
}

// RevokedMatch looks the credentials up in a revoked list: the reason
// (RevokedAgent or RevokedGrant) and the entry for the first one the list
// refuses, or "". It is an error when text is not such a list.
func RevokedMatch(text string, credentials ...map[string]any) (reason, entry string, err error) {
	list := make([]any, len(credentials))
	for i, c := range credentials {
		list[i] = c
	}
	answer, err := core.GrantChainRules(map[string]any{"fn": "revokedMatch", "text": text, "credentials": list})
	if err != nil {
		return "", "", err
	}
	var out struct {
		OK    []string `json:"ok"`
		Error string   `json:"error"`
	}
	if err := core.Into(answer, &out); err != nil {
		return "", "", err
	}
	if out.Error != "" {
		return "", "", errors.New(out.Error)
	}
	if len(out.OK) == 2 {
		return out.OK[0], out.OK[1], nil
	}
	return "", "", nil
}
