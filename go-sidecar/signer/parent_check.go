package signer

import (
	"encoding/json"
	"log"
	"strings"
	"sync"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
)

// GrantKeys is what the signatures of parent grants are checked with before
// anything is signed under them. A did:key grant needs none of it: the DID is
// its key. Signing fetches nothing.
type GrantKeys struct {
	// Keys holds the keys of grant issuers, by DID (a policy's trust.keys,
	// say). A post-quantum key makes that proof required.
	Keys map[string]GuardKey
	// Documents holds the DID documents of grant issuers, by DID.
	Documents map[string]map[string]any
}

// UncheckedGrant is one thing signing could not check about a parent grant,
// because the key of the issuer is not at hand.
type UncheckedGrant struct {
	// DID is the issuer of the grant.
	DID string `json:"did"`
	// What was not checked: "signature" or "post-quantum proof".
	What string `json:"what"`
	// GrantDigest names the grant (see GrantDigest).
	GrantDigest string `json:"grantDigest"`
}

// String says it in words.
func (u UncheckedGrant) String() string {
	return "the " + u.What + " of the grant from " + shown.DID(u.DID) + " was not checked here"
}

// GrantCheck is the answer of CheckParentGrants.
type GrantCheck struct {
	// Refusal is why signing under the grants is refused, or "".
	Refusal string `json:"refusal"`
	// Unchecked lists what no key was at hand for.
	Unchecked []UncheckedGrant `json:"unchecked"`
}

// CheckParentGrants checks the signatures of a parent (a grant, or a grant
// chain root first) with the keys at hand. Sign runs the same check by
// itself, so call this only to look at a grant before using it.
func CheckParentGrants(parent any, known GrantKeys) (*GrantCheck, error) {
	if m, isMap := parent.(map[string]any); isMap && m == nil {
		parent = nil
	}
	request := map[string]any{"parentCredential": parent, "now": formatISO8601(timeNow().UTC())}
	known.addTo(request)
	if err := requestPlainJSON(request); err != nil {
		return nil, err
	}
	return checkParentGrants(request)
}

func checkParentGrants(request map[string]any) (*GrantCheck, error) {
	answer, err := core.CheckParentGrants(request)
	if err != nil {
		return nil, coreError(err)
	}
	var check GrantCheck
	if err := json.Unmarshal(answer, &check); err != nil {
		return nil, err
	}
	return &check, nil
}

// addTo puts what is known about the issuers of the parent's grants into a
// signing request.
func (known GrantKeys) addTo(request map[string]any) {
	if len(known.Keys) == 0 && len(known.Documents) == 0 {
		return
	}
	grants, err := ParentGrants(request["parentCredential"])
	if err != nil {
		return // signing refuses the parent, and says why
	}
	maps := map[string]map[string]any{}
	put := func(member, did string, value any) {
		if maps[member] == nil {
			maps[member] = map[string]any{}
			request[member] = maps[member]
		}
		maps[member][did] = value
	}
	for _, grant := range grants {
		did := grantIssuer(grant)
		if key, pinned := known.Keys[did]; pinned {
			if key.Ed25519 != "" {
				put("resolvedKeys", did, key.Ed25519)
			}
			if key.MLDSA44 != "" {
				put("mldsa44Keys", did, key.MLDSA44)
			}
			if key.SLHDSA128 != "" {
				put("slhdsa128Keys", did, key.SLHDSA128)
			}
		}
		if document := known.Documents[did]; document != nil && isWebDID(did) {
			put("documents", did, document)
		}
	}
}

func isWebDID(did string) bool {
	return strings.HasPrefix(did, "did:web:") || strings.HasPrefix(did, "did:webvh:")
}

// grantIssuer is the DID a grant names as its issuer, or "".
func grantIssuer(grant map[string]any) string {
	issuer := grant["issuer"]
	if object, isObject := issuer.(map[string]any); isObject {
		issuer = object["id"]
	}
	did, _ := issuer.(string)
	return did
}

// allChecked is true when nothing can be left unchecked about a parent: every
// grant is from a did:key, which is its own key, and carries one proof.
func allChecked(parent any) bool {
	grants, err := ParentGrants(parent)
	if err != nil {
		return false
	}
	for _, grant := range grants {
		if _, oneProof := grant["proof"].(map[string]any); !oneProof ||
			!strings.HasPrefix(grantIssuer(grant), "did:key:") {
			return false
		}
	}
	return true
}

// toldUnchecked holds the grants a log line was written for.
var toldUnchecked = struct {
	sync.Mutex
	seen map[UncheckedGrant]bool
}{seen: map[UncheckedGrant]bool{}}

// sayUnchecked says what signing could not check about the parent grants of
// a request: to tell, or with one log line for each grant.
func sayUnchecked(request map[string]any, tell func(UncheckedGrant)) {
	parent, has := request["parentCredential"]
	if !has || allChecked(parent) {
		return
	}
	ask := map[string]any{}
	for _, member := range []string{"parentCredential", "now", "documents", "resolvedKeys", "mldsa44Keys", "slhdsa128Keys"} {
		if value, has := request[member]; has {
			ask[member] = value
		}
	}
	check, err := checkParentGrants(ask)
	if err != nil {
		return // the credential is signed: this is only the note about it
	}
	for _, unchecked := range check.Unchecked {
		if tell != nil {
			tell(unchecked)
			continue
		}
		toldUnchecked.Lock()
		told := toldUnchecked.seen[unchecked]
		if !told {
			if len(toldUnchecked.seen) >= 1024 {
				clear(toldUnchecked.seen)
			}
			toldUnchecked.seen[unchecked] = true
		}
		toldUnchecked.Unlock()
		if !told {
			log.Printf("Vouch Protocol: %s, because that issuer's key is not at hand. Whoever receives the call checks it.", unchecked)
		}
	}
}
