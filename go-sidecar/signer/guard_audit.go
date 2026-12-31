// The guard's audit trail: one entry for each decision, allowed or refused,
// written before the answer goes back.
//
// Where the trail is, and what one entry holds, is decided in the Rust core
// (core/vouch-core/src/guard_audit.rs), the same for every SDK: by default
// vouch-audit.jsonl next to the policy file, or in the current folder for a
// policy built in code. The core writes each entry through the trail writer
// every language uses, under one lock, so processes in any language can share
// one file. An entry never holds a call's arguments, a request body or a
// secret.

package signer

import (
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

// Audit says where a guard records its decisions, set in code. It wins over
// the policy's "audit" member.
//
//	signer.NewGuard(p, signer.WithAudit(signer.Audit{Off: true}))                            // record nothing
//	signer.NewGuard(p, signer.WithAudit(signer.Audit{File: "logs/audit.jsonl"}))             // record here
//	signer.NewGuard(p, signer.WithAudit(signer.Audit{File: "logs/audit.jsonl", Required: true}))
//	signer.NewGuard(p, signer.WithAudit(signer.Audit{Required: true}))                       // the default file, required
//
// A File that is not a whole path is next to the policy file (or in the
// current folder). A guard whose named file cannot be written does not start.
type Audit struct {
	// Off records nothing.
	Off bool
	// File is the file to record in. "" is vouch-audit.jsonl next to the
	// policy file.
	File string
	// Required refuses a call whose entry could not be written, with the
	// reason "audit not written".
	Required bool
}

// WithAudit sets where the guard records each decision. Without it, the guard
// records as the policy says: by default in vouch-audit.jsonl next to the
// policy file. Read the trail with `vouch history <DID>`.
func WithAudit(audit Audit) GuardOption {
	return func(g *Guard) { g.audit = &audit }
}

// AuditPath is the file this guard records each decision in, or "" when it
// records nothing.
func (g *Guard) AuditPath() string {
	if g.recording == nil {
		return ""
	}
	return g.recording.path
}

// recording is where a running guard records.
type recording struct {
	path     string
	required bool
	policyID string
	// on is false when the default place could not be written at start:
	// the guard then serves without recording, unless entries are required.
	on bool
}

// auditCall is a call as the trail shows it. A tool call shows only the
// resource its template made (made), never its arguments.
type auditCall struct {
	action   string
	resource string
	made     *string
	tool     bool
}

func (c auditCall) json() map[string]any {
	if c.tool {
		var made any
		if c.made != nil {
			made = *c.made
		}
		return map[string]any{"action": c.action, "logResource": made}
	}
	return map[string]any{"action": c.action, "resource": c.resource}
}

// given is the setting as the core reads it: false, or {"file"?,
// "required"?}.
func (a Audit) given() (any, error) {
	if a.Off {
		if a.File != "" || a.Required {
			return nil, fmt.Errorf("%w: signer.Audit sets Off with File or Required: choose one", ErrGuardPolicy)
		}
		return false, nil
	}
	given := map[string]any{}
	if a.File != "" {
		given["file"] = a.File
	}
	if a.Required {
		given["required"] = true
	}
	return given, nil
}

// workingFolder is the folder a guard with no policy file records in: the
// current one. The package's tests point it at a temporary folder.
var workingFolder = os.Getwd

// startRecording works out where the guard records, and checks it can write
// there. A file named on purpose that cannot be written stops the start.
func (g *Guard) startRecording() error {
	var given any
	if g.audit != nil {
		var err error
		if given, err = g.audit.given(); err != nil {
			return err
		}
	}
	text := g.policy.PolicyText
	if text == "" {
		text = `{"version": 1}`
	}
	request := map[string]any{"fn": "start", "policy": text, "given": given}
	if g.policy.PolicyFile != "" {
		request["policyFile"] = g.policy.PolicyFile
	} else {
		folder, err := workingFolder()
		if err != nil {
			return fmt.Errorf("%w: the working directory is not known (%v)", ErrGuardPolicy, err)
		}
		request["folder"] = folder
	}
	raw, err := core.GuardAudit(request)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrGuardPolicy, err)
	}
	var answer struct {
		PolicyID string  `json:"policyId"`
		Path     *string `json:"path"`
		Required bool    `json:"required"`
		OK       bool    `json:"ok"`
		Say      *struct {
			Text string `json:"text"`
		} `json:"say"`
		Error *string `json:"error"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return fmt.Errorf("%w: the audit trail's answer cannot be read: %v", ErrGuardPolicy, err)
	}
	if answer.Error != nil {
		return fmt.Errorf("%w: %s", ErrGuardPolicy, *answer.Error)
	}
	if answer.Say != nil && answer.Say.Text != "" {
		log.Print(answer.Say.Text)
	}
	if answer.Path == nil {
		return nil
	}
	g.recording = &recording{path: *answer.Path, required: answer.Required, policyID: answer.PolicyID, on: answer.OK}
	return nil
}

// recorded writes the decision to the trail, before it goes back. When the
// policy requires an entry and it could not be written, the answer is a no.
// A clock or a writer that fails is an entry not written, never a crash.
func (g *Guard) recorded(decision GuardDecision, call auditCall) GuardDecision {
	r := g.recording
	if r == nil || !(r.on || r.required) {
		return decision
	}
	if g.record(r, decision, call) || !r.required {
		return decision
	}
	refused := guardDeny(GuardReasonAuditNotWritten, "")
	refused.Issuer, refused.Note = decision.Issuer, "audit_not_written"
	refused.Help, _ = help.For(GuardReasonAuditNotWritten, "")
	return refused
}

// auditReady is false when the policy requires an entry and none could be
// written to the trail now (the core's "ready"). It never panics.
func (g *Guard) auditReady() (ready bool) {
	r := g.recording
	if r == nil || !r.required {
		return true
	}
	defer func() {
		if recover() != nil {
			ready = false
		}
	}()
	raw, err := core.GuardAudit(map[string]any{"fn": "ready", "path": r.path})
	if err != nil {
		return false
	}
	var answer struct {
		Ready bool `json:"ready"`
	}
	return json.Unmarshal(raw, &answer) == nil && answer.Ready
}

// auditNotReady is the refusal of a call whose required entry cannot be
// written now.
func (g *Guard) auditNotReady(shown string) GuardDecision {
	d := guardDeny(GuardReasonAuditNotWritten, "")
	d.Issuer, d.Note = shown, "audit_not_written"
	return d
}

// record writes one entry, and says whether it was written.
func (g *Guard) record(r *recording, decision GuardDecision, call auditCall) (written bool) {
	defer func() {
		if recover() != nil {
			written = false
		}
	}()
	var passport any
	if p := decision.Passport; p != nil {
		said := map[string]any{"issuer": p.Issuer, "credentialId": p.CredentialID}
		if p.KeyNamedBy != "" {
			said["keyNamedBy"] = p.KeyNamedBy
		}
		passport = said
	}
	raw, err := core.GuardAudit(map[string]any{
		"fn":       "record",
		"path":     r.path,
		"now":      timefmt.Format(g.now()),
		"policyId": r.policyID,
		"call":     call.json(),
		"decision": map[string]any{
			"allowed":  decision.Allowed,
			"reason":   decision.Reason,
			"code":     decision.Code,
			"issuer":   decision.Issuer,
			"ruleId":   decision.RuleID,
			"passport": passport,
		},
	})
	if err != nil {
		return false
	}
	var answer struct {
		Written bool `json:"written"`
		Say     *struct {
			Text string `json:"text"`
		} `json:"say"`
	}
	if json.Unmarshal(raw, &answer) != nil {
		return false
	}
	if answer.Say != nil && answer.Say.Text != "" {
		log.Print(answer.Say.Text)
	}
	return answer.Written
}
