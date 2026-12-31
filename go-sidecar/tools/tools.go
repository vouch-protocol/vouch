// Package tools signs tools, checks a set of tools, and scans text for keys.
//
// Every function takes the request's members, with the same names in every
// Vouch Protocol SDK.
package tools

import (
	"maps"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/rulesreq"
)

// Members is a rule's request members, or its answer.
type Members = rulesreq.Members

func run(fn string, members Members, needsNow bool) (Members, error) {
	return rulesreq.Run(core.ToolRules, rulesreq.Request(fn, members, needsNow, nil))
}

// SignTool signs a tool's name, description and input schema ("seedB64",
// "did", "tool" as JSON text). The signature is a pair by default (new in
// 5.1.0): "mldsaSecretKey" and "mldsaPublicKey" (standard base64 of the raw key
// bytes) make the ML-DSA one, and "postQuantum": false leaves it out.
func SignTool(members Members) (Members, error) { return run("toolSign", members, true) }

// CheckTool says whether to call a tool ("tool", "publishers", and as you like
// "requireSigned" and "approved"). A publisher has two keys: {DID: {"ed25519",
// "mldsa"}}. "requirePostQuantum": false takes a tool signed with 5.0.0 or
// older, which has one signature.
func CheckTool(members Members) (Members, error) { return run("toolCheck", members, false) }

// ApproveTool checks a tool a person is approving. When it is allowed, keep its
// "digest" under its "name".
func ApproveTool(members Members) (Members, error) {
	all := Members{}
	maps.Copy(all, members)
	all["approve"] = true
	return run("toolCheck", all, false)
}

// ToolDigest is the digest of the parts of a tool that are signed ("tool").
func ToolDigest(members Members) (Members, error) { return run("toolDigest", members, false) }

// AnalyzeTrifecta says whether a set of tools can read private data, take in
// strange text and send things out ("capabilities", or a "credential": the JSON
// text of a credential, a grant or a grant chain). It gives an error when the
// credential cannot be read in full, or names nothing.
func AnalyzeTrifecta(members Members) (Members, error) { return run("trifecta", members, false) }

// ScanText finds private keys in a text. The answer never holds a letter of a
// key.
func ScanText(text string) (Members, error) {
	return run("scanText", Members{"text": text}, false)
}
