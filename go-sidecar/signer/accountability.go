package signer

// The audit trail's signed papers, the public log, outcomes, history, limits
// on a permission and actions that wait, over the Rust core.
//
// Each function takes one object and answers with one. A member that is a
// signed record ("commitment", "credential", "context", "treeHead" ...) is
// that record's JSON text, so no number in it changes on the way; a map given
// there is written to text first. A signer is {"did", "verificationMethod",
// "created", "seed"}, the seed in standard base64. A request that cannot be
// used, or a rule that refuses to sign, is an error.

import (
	"errors"
	"fmt"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// The members that hold a record's JSON text, and the lists of them.
var (
	recordMembers = []string{
		"commitment", "credential", "context", "caveat", "parent", "attenuation", "secret",
		"treeHead", "oldHead", "newHead", "intentCredential", "executeCredential",
		"escrowReceipt", "logReceipt", "attestation", "justification", "document", "entry",
	}
	recordLists = []string{"chain", "caveats", "vetoes", "otherIntents"}
)

// ruleRequest copies params, names the rule and writes records as text.
func ruleRequest(rule string, params map[string]any) (map[string]any, error) {
	if _, ok := params["fn"]; ok {
		return nil, errors.New(`the request holds a member "fn"`)
	}
	request := make(map[string]any, len(params)+1)
	for name, value := range params {
		request[name] = value
	}
	for _, name := range recordMembers {
		text, err := recordText(request[name])
		if err != nil {
			return nil, err
		}
		if text != nil {
			request[name] = text
		}
	}
	for _, name := range recordLists {
		list, ok := request[name].([]any)
		if maps, isMaps := request[name].([]map[string]any); isMaps {
			for _, m := range maps {
				list = append(list, m)
			}
			ok = true
		}
		if !ok {
			continue
		}
		texts := make([]any, len(list))
		for i, item := range list {
			texts[i] = item
			text, err := recordText(item)
			if err != nil {
				return nil, err
			}
			if text != nil {
				texts[i] = text
			}
		}
		request[name] = texts
	}
	request["fn"] = rule
	return request, nil
}

// recordText is the JSON text of a record given as a map, or nil for any
// other value, which goes to the core as it is.
func recordText(value any) (any, error) {
	record, ok := value.(map[string]any)
	if !ok || record == nil {
		return nil, nil
	}
	if err := core.CheckExactJSON(record); err != nil {
		return nil, err
	}
	text, err := core.Marshal(record)
	if err != nil {
		return nil, err
	}
	return string(text), nil
}

func ruleAnswer(out []byte, err error) (map[string]any, error) {
	if err != nil {
		return nil, coreError(err)
	}
	var answer map[string]any
	if err := core.IntoNumbers(out, &answer); err != nil {
		return nil, err
	}
	return answer, nil
}

func accountabilityRule(rule string, params map[string]any) (map[string]any, error) {
	request, err := ruleRequest(rule, params)
	if err != nil {
		return nil, err
	}
	if err := core.CheckExactJSON(request); err != nil {
		return nil, err
	}
	return ruleAnswer(core.AccountabilityRules(request))
}

func trailRule(rule string, params map[string]any) (map[string]any, error) {
	if _, ok := params["fn"]; ok {
		return nil, errors.New(`the request holds a member "fn"`)
	}
	request := map[string]any{"fn": rule}
	for name, value := range params {
		request[name] = value
	}
	if err := core.CheckExactJSON(request); err != nil {
		return nil, err
	}
	return ruleAnswer(core.TrailFile(request))
}

func reasonedRule(rule string, params map[string]any) (map[string]any, error) {
	request, err := ruleRequest(rule, params)
	if err != nil {
		return nil, err
	}
	if err := core.CheckExactJSON(request); err != nil {
		return nil, err
	}
	return ruleAnswer(core.ReasoningRules(request, nil))
}

// VerifyCapability answers whether a chain of limited permissions allows an
// action: {"chain", "context", "now"?, "clockSkewSeconds"?, "rootIssuer"? or
// "trustedRoot"?, "maxCaveats"?} to {"ok", "reason"}. keyOf gives an
// issuer's key (a Multikey, or "" for none: a did:key then uses the key it
// holds). revoked says whether a link id or a DID is revoked; nil means
// nothing is. A lookup that fails refuses. mldsaKeyOf gives an issuer's ML-DSA
// key (a "u" Multikey, or "" for none): each permission carries both
// signatures (new in 5.1.0).
func VerifyCapability(params map[string]any, keyOf func(did string) (string, error), revoked func(id string) (bool, error), mldsaKeyOf ...func(did string) (string, error)) (map[string]any, error) {
	if _, ok := params["answers"]; ok {
		return nil, errors.New("the request holds a member this function fills in")
	}
	request := make(map[string]any, len(params)+2)
	for name, value := range params {
		request[name] = value
	}
	if _, ok := request["now"]; !ok {
		request["now"] = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	}
	keys, gone := map[string]any{}, map[string]any{}
	for round := 0; round < 4; round++ {
		request["answers"] = map[string]any{"keys": keys, "revoked": gone}
		answer, err := reasonedRule("verifyCapability", request)
		if err != nil {
			return nil, err
		}
		ask, ok := answer["ask"].(map[string]any)
		if !ok {
			return answer, nil
		}
		dids, _ := ask["keys"].([]any)
		for _, item := range dids {
			did := fmt.Sprint(item)
			var found any
			if keyOf != nil {
				if key, err := keyOf(did); err != nil {
					found = false
				} else if key != "" {
					found = key
				}
			}
			if second := given(mldsaKeyOf); second != nil && found != false {
				if key, err := second(did); err != nil {
					found = false
				} else if key != "" {
					found = map[string]any{"ed25519": found, "mldsa": key}
				}
			}
			keys[did] = found
		}
		ids, _ := ask["revoked"].([]any)
		for _, item := range ids {
			id := fmt.Sprint(item)
			isRevoked := false
			if revoked != nil {
				was, err := revoked(id)
				isRevoked = was || err != nil
			}
			gone[id] = isRevoked
		}
	}
	return nil, errors.New("the capability check still asks for more after its answers")
}

// Rules

// VerifyExport: Takes {"document", "publicKey"}: is a signed export whole and signed by this key?
func VerifyExport(params map[string]any) (map[string]any, error) {
	return accountabilityRule("verifyExport", params)
}

// BuildOversight: Takes {"signer", "reviewer", "actionRef", "decision", "note"?, "reviewedAt"?}: record that a person looked.
func BuildOversight(params map[string]any) (map[string]any, error) {
	return accountabilityRule("buildOversight", params)
}

// VerifyOversight: Takes {"document", "publicKey"}: is it signed by this key?
func VerifyOversight(params map[string]any) (map[string]any, error) {
	return accountabilityRule("verifyOversight", params)
}

// EntryDigest: Takes {"entry" | "entryText" | "entryBytes"}: the digest a public log keeps.
func EntryDigest(params map[string]any) (map[string]any, error) {
	return accountabilityRule("entryDigest", params)
}

// LogRoot: Takes {"digests"}: the root of the log.
func LogRoot(params map[string]any) (map[string]any, error) {
	return accountabilityRule("logRoot", params)
}

// InclusionProof: Takes {"digests", "index", "treeSize"?}: that an entry is in the log.
func InclusionProof(params map[string]any) (map[string]any, error) {
	return accountabilityRule("inclusionProof", params)
}

// ConsistencyProof: Takes {"digests", "oldSize"}: that nothing was taken out of the log.
func ConsistencyProof(params map[string]any) (map[string]any, error) {
	return accountabilityRule("consistencyProof", params)
}

// SignTreeHead: Takes {"digests", "logId", "signer"}: the log signs where it stands.
func SignTreeHead(params map[string]any) (map[string]any, error) {
	return accountabilityRule("signTreeHead", params)
}

// VerifyTreeHead: Takes {"treeHead", "logPublicKey", "logId"?}.
func VerifyTreeHead(params map[string]any) (map[string]any, error) {
	return accountabilityRule("verifyTreeHead", params)
}

// CheckInclusion: Takes {"entry", "index", "treeHead", "proof", "logPublicKey", "logId"?}.
func CheckInclusion(params map[string]any) (map[string]any, error) {
	return accountabilityRule("checkInclusion", params)
}

// CheckConsistency: Takes {"oldHead", "newHead", "proof", "logPublicKey", "logId"?}.
func CheckConsistency(params map[string]any) (map[string]any, error) {
	return accountabilityRule("checkConsistency", params)
}

// CommitOutcome: Takes {"signer", "claim", "settlement", ...}: say what you expect, before the action.
func CommitOutcome(params map[string]any) (map[string]any, error) {
	return accountabilityRule("commitOutcome", params)
}

// VerifyCommitment: Takes {"commitment", "publicKey"}.
func VerifyCommitment(params map[string]any) (map[string]any, error) {
	return accountabilityRule("verifyCommitment", params)
}

// AttestOutcome: Takes {"signer", "commitment", "outcome", ...}: sign what came of it.
func AttestOutcome(params map[string]any) (map[string]any, error) {
	return accountabilityRule("attestOutcome", params)
}

// VerifyAttestation: Takes {"attestation", "publicKey", "commitment"?, "committerPublicKey"?}.
func VerifyAttestation(params map[string]any) (map[string]any, error) {
	return accountabilityRule("verifyAttestation", params)
}

// TimestampAnchor: Takes {"method", "reference", ...}: a proof that a commitment existed by a time.
func TimestampAnchor(params map[string]any) (map[string]any, error) {
	return accountabilityRule("timestampAnchor", params)
}

// AccountabilityPointer: Takes {"ledger", ...}: where the records of an agent are kept.
func AccountabilityPointer(params map[string]any) (map[string]any, error) {
	return accountabilityRule("accountabilityPointer", params)
}

// BuildHistory: Takes {"did", "auditTrails"?, "auditHeads"?, "flightRecorders"?, "transparency"?, "grants"?, "vitalsDirs"?, "livePasses"?, "keys"?, "auditHeadKey"?, "auditHeadSigners"?, "logPublicKey"?, "mldsaKeys"?}: every record about one agent, each one checked.
func BuildHistory(params map[string]any) (map[string]any, error) {
	return trailRule("history", params)
}

// RenderTable: Takes {"did", "records"}: the history as a plain text table.
func RenderTable(params map[string]any) (map[string]any, error) {
	return accountabilityRule("historyTable", params)
}

// BuildCapability: One link of a permission with limits.
func BuildCapability(params map[string]any) (map[string]any, error) {
	return reasonedRule("buildCapability", params)
}

// EvaluateCaveat: Takes {"caveat", "context"}: does this limit allow the action?
func EvaluateCaveat(params map[string]any) (map[string]any, error) {
	return reasonedRule("evaluateCaveat", params)
}

// ChainCaveats: Takes {"chain"}: every limit of the chain.
func ChainCaveats(params map[string]any) (map[string]any, error) {
	return reasonedRule("chainCaveats", params)
}

// CommitIntent: Announce a big action, and start its waiting time.
func CommitIntent(params map[string]any) (map[string]any, error) {
	return reasonedRule("commitIntent", params)
}

// VerifyIntent: Takes {"credential", "publicKey"}: is the announcement genuine?
func VerifyIntent(params map[string]any) (map[string]any, error) {
	return reasonedRule("verifyIntent", params)
}

// VetoIntent: Stop an announced action.
func VetoIntent(params map[string]any) (map[string]any, error) {
	return reasonedRule("vetoIntent", params)
}

// Execute: Say the waiting time is over and the action runs.
func Execute(params map[string]any) (map[string]any, error) {
	return reasonedRule("execute", params)
}

// CheckExecution: May the action run? {"ok", "reason"}. A witness of the announcement time is required unless "requireWitness" is false; "minClass" and "minWaitSeconds" are your own rule.
func CheckExecution(params map[string]any) (map[string]any, error) {
	return reasonedRule("checkExecution", params)
}
