package signer

import (
	"encoding/json"
	"strings"
)

// WithGuardJobStore sets the counter the guard counts calls under a job card
// in: a MemoryJobStore, or a FileJobStore that every guard on the computer
// shares. Give it the store the card was signed for (JobCardOptions.Store).
// Without one, the guard counts in the folder store the card names, under
// JobsFolder(); a call whose store is not there is refused, with nothing
// counted.
func WithGuardJobStore(store JobStore) GuardOption {
	return func(g *Guard) { g.jobs = store }
}

// maybeJob is true when a call may be under a job card: the core is asked
// then. It names a job resource, or its chain starts at a card.
func maybeJob(credential map[string]any, resource string) bool {
	if strings.HasPrefix(resource, jobResourcePrefix) {
		return true
	}
	subject, _ := credential["credentialSubject"].(map[string]any)
	links, _ := subject["delegationChain"].([]any)
	if len(links) == 0 {
		return false
	}
	first, _ := links[0].(map[string]any)
	grant, _ := first["parentCredential"].(map[string]any)
	for _, name := range []string{"credentialSubject", "intent", "policy"} {
		grant, _ = grant[name].(map[string]any)
	}
	_, isCard := grant["job"].(map[string]any)
	return isCard
}

// jobResourceFor is the credential's claimed resource when it is the job call
// resource of exactly these arguments, else "".
func jobResourceFor(claimed string, arguments map[string]any) string {
	if !strings.HasPrefix(claimed, jobResourcePrefix) || arguments == nil {
		return ""
	}
	cardID, _, _ := strings.Cut(claimed[len(jobResourcePrefix):], "/")
	if cardID == "" {
		return ""
	}
	made, err := jobRule("job.callResource", map[string]any{"cardId": cardID, "arguments": arguments})
	if err != nil || made["resource"] != claimed {
		return ""
	}
	return claimed
}

// jobStep is the core's next job step for a verified credential (job.guard).
// A card the core cannot read is a refusal. cardPinned: the call is let
// through on its card's pinned owner, so the owner is checked against the
// pins.
func (g *Guard) jobStep(text []byte, call GuardCall, target string, spend bool, done map[string]any, cardPinned bool) map[string]any {
	var storeID any
	if g.jobs != nil {
		storeID = g.jobs.StoreID()
	}
	arguments := call.Arguments
	if arguments == nil {
		arguments = map[string]any{}
	}
	asked := map[string]any{"action": call.Action, "target": target, "resource": call.Resource, "arguments": arguments}
	if call.takes != nil || call.takesAny {
		asked["takes"], asked["takesAny"] = call.takes, call.takesAny
	}
	request := map[string]any{
		"credential": json.RawMessage(text),
		"call":       asked,
		"storeId":    storeID,
		"consume":    spend,
		"done":       done,
	}
	// credential.requirePostQuantumJobCards, or a call let through on its
	// card's pinned owner: the owners pinned with an ML-DSA key, each with
	// that key.
	if g.policy.RequirePostQuantumJobCards || cardPinned {
		pinned := map[string]any{}
		for did, key := range g.policy.Keys {
			if key.MLDSA != "" {
				pinned[did] = key.MLDSA
			}
		}
		request["pinnedOwners"] = pinned
	}
	step, err := jobRule("job.guard", request)
	if err != nil {
		return map[string]any{"next": "done", "job": true, "decision": map[string]any{
			"allowed": false, "code": "job_outside", "detail": "the job card could not be checked: " + err.Error(),
		}}
	}
	return step
}

// jobTake asks the job store what the core said to ask. Without a store of
// its own the guard counts in the folder store the card names, under
// JobsFolder(), as every SDK's guard does; a folder that is not there refuses
// the call with nothing counted.
func (g *Guard) jobTake(step map[string]any, call GuardCall, text []byte) map[string]any {
	if counter, ok := g.jobs.(signedCallCounter); ok {
		// A store on another server (a vitals counter) is handed the signed
		// call, which it checks again before it counts.
		return counter.count(json.RawMessage(text), call.Arguments, call.LivePass, call.SessionProof, jobTime(g.now()))
	}
	jobs := g.jobs
	if jobs == nil {
		storeID, _ := step["storeId"].(string)
		opened, err := OpenFileJobStore(storeID, "", false)
		if err != nil {
			return map[string]any{"answer": "unavailable", "why": err.Error()}
		}
		jobs = opened
	}
	check, _ := step["check"].(map[string]any)
	if step["store"] == "free" {
		return jobs.Free(check)
	}
	arguments := call.Arguments
	if arguments == nil {
		arguments = map[string]any{}
	}
	return jobs.Take(check, arguments, jobTime(g.now()))
}

// jobAllows is true when the core's job decision allows the call.
func jobAllows(step map[string]any) bool {
	decision, _ := step["decision"].(map[string]any)
	return decision["allowed"] == true
}

// jobRefusal is the guard's refusal for the core's job decision, in its words.
func jobRefusal(step map[string]any) GuardDecision {
	decision, _ := step["decision"].(map[string]any)
	code, _ := decision["code"].(string)
	if code == "" {
		code = "job_outside"
	}
	reason, _ := decision["reason"].(string)
	if reason == "" {
		reason = jobReason(code)
	}
	detail, _ := decision["detail"].(string)
	// Why the counter gave no answer: for the owner's log alone.
	note, _ := decision["note"].(string)
	return GuardDecision{Reason: reason, Detail: detail, Code: code, Note: note}
}

// jobReason is the core's words for a job refusal code.
func jobReason(code string) string {
	said, err := jobRule("job.reasons", nil)
	if err == nil {
		reasons, _ := said["reasons"].([]any)
		for _, each := range reasons {
			entry, _ := each.(map[string]any)
			if entry["code"] == code {
				if reason, ok := entry["reason"].(string); ok {
					return reason
				}
			}
		}
	}
	return "outside the job card"
}

// jobLastLook asks a vitals counter, right before the guard allows a call it
// counted there, whether the job was stopped, or the caller paused, after
// the count. A stop, a pause, or a counter that cannot answer at this moment,
// refuses the call; the slot or
// the yes the count took stays used, so a stopped job runs nothing more and
// a limit is never passed. Nil when the call may run.
func (g *Guard) jobLastLook(text []byte, checked map[string]any) *GuardDecision {
	counter, ok := g.jobs.(signedCallCounter)
	if !ok {
		return nil
	}
	said := counter.lastLook(json.RawMessage(text), jobTime(g.now()))
	switch said {
	case "allowed":
		return nil
	case "stopped", "paused":
		answer, err := jobRule("job.answer", map[string]any{"check": checked, "taken": map[string]any{"answer": said}})
		if err == nil {
			d := jobRefusal(map[string]any{"decision": answer})
			return &d
		}
	}
	return &GuardDecision{
		Reason: jobReason("job_store_unavailable"),
		Code:   "job_store_unavailable",
		Detail: "The job counter could not be reached right before the tool was to run, so the call was refused. " +
			"It was counted already.",
	}
}
