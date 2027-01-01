// Trace spans for signing, verifying and guard decisions. Off by default.
//
// There is no tracing dependency here: the host passes a TelemetryTracer, a few
// lines over OpenTelemetry. The span names, attributes and events are those of
// the Python and TypeScript SDKs (docs/observability/opentelemetry.md).
//
// A span never carries the call's arguments, the intent's resource, keys,
// proofs or anything fetched. A refused call puts no text its caller chose on
// its span.

package signer

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
)

// TelemetryTracer starts one span for one operation.
type TelemetryTracer interface {
	StartSpan(name string) TelemetrySpan
}

// TelemetrySpan is one span. Every value is text. A span of an operation that
// failed (not one that was refused) has the attribute "error.type": mark its
// status as an error.
type TelemetrySpan interface {
	SetAttribute(key, value string)
	AddEvent(name string, attributes map[string]string)
	End()
}

type telemetryConfig struct {
	tracer   TelemetryTracer
	partners []string
}

var telemetryOn atomic.Pointer[telemetryConfig]

// EnableTelemetry turns the spans on. recordRefusedIssuers are the DIDs of
// partners whose refusals you want to see: a guard's span for a refused
// credential that claims to be from one of them carries it as
// vouch.refusal.issuer. No other refused issuer is ever recorded. Each call
// replaces the tracer and the list.
func EnableTelemetry(tracer TelemetryTracer, recordRefusedIssuers ...string) error {
	if tracer == nil {
		return errors.New("vouch: EnableTelemetry takes a tracer")
	}
	for _, did := range recordRefusedIssuers {
		if !strings.HasPrefix(did, "did:") || !shown.OnSpan(did) {
			return fmt.Errorf("vouch: recordRefusedIssuers: %q is not a DID", did)
		}
	}
	telemetryOn.Store(&telemetryConfig{tracer, slices.Clone(recordRefusedIssuers)})
	return nil
}

// DisableTelemetry turns the spans off again, and forgets the partner list.
func DisableTelemetry() { telemetryOn.Store(nil) }

// TelemetryEnabled is true after EnableTelemetry.
func TelemetryEnabled() bool { return telemetryOn.Load() != nil }

// Python's \s, for a regular expression.
const spaces = `\t-\r\x1c-\x20\x85\xa0\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

var didInText = regexp.MustCompile(`(?i)did:[^` + spaces + "`'\"()]+")

var reasonCode = regexp.MustCompile(`^[a-z0-9_]+$`)

// FixedReason is a refusal reason as it may go on a span: any DID in it is
// replaced with "<did>", and what is in brackets, or follows the colon of a
// reason code, is left out. Text that is still not plain printable text of at
// most 160 characters is "refused".
func FixedReason(reason string) string {
	text := didInText.ReplaceAllString(reason, "<did>")
	text, _, _ = strings.Cut(text, " (")
	if head, _, found := strings.Cut(text, ":"); found && reasonCode.MatchString(head) {
		text = head
	}
	return shown.SpanText(strings.TrimFunc(text, isPythonSpace), "refused")
}

// ShowableAction is an action name as it may go on a span: plain printable text
// of at most 160 characters, else "<action>".
func ShowableAction(action string) string { return shown.SpanText(action, shown.ActionStandIn) }

// label is other text somebody chose, as a span shows it, or "" for none.
func label(text, standIn string) string {
	if text == "" {
		return ""
	}
	return shown.SpanText(text, standIn)
}

// proofSuites is the proof suite of a credential, or the suites of a proof set
// joined with "+", or "".
func proofSuites(credential any) string {
	object, _ := credential.(map[string]any)
	var proofs []any
	switch p := object["proof"].(type) {
	case []any:
		proofs = p
	case []map[string]any:
		for _, each := range p {
			proofs = append(proofs, each)
		}
	default:
		proofs = []any{p}
	}
	var suites []string
	for _, each := range proofs {
		proof, _ := each.(map[string]any)
		if suite, _ := proof["cryptosuite"].(string); shown.OnSpan(suite) {
			suites = append(suites, suite)
		}
	}
	return strings.Join(suites, "+")
}

// -- one operation ---------------------------------------------------------------

// operation is one span being written. The zero value does nothing. A tracer
// that panics never changes what the operation answers.
type operation struct{ span TelemetrySpan }

func quietly(do func()) {
	defer func() { _ = recover() }()
	do()
}

func startOperation(config *telemetryConfig, kind string) operation {
	var op operation
	quietly(func() { op.span = config.tracer.StartSpan("vouch." + kind) })
	op.set("vouch.operation", kind)
	return op
}

func (o operation) set(key, value string) {
	if o.span != nil && value != "" {
		quietly(func() { o.span.SetAttribute(key, value) })
	}
}

// decided records the decision, as attributes and as one vouch.decision event.
func (o operation) decided(allowed bool, reason, detail string) {
	if o.span == nil {
		return
	}
	attributes := map[string]string{"vouch.decision": "allow"}
	if !allowed {
		attributes["vouch.decision"] = "refuse"
		attributes["vouch.refusal.reason"] = FixedReason(reason)
		if detail != "" {
			attributes["vouch.refusal.detail"] = FixedReason(detail)
		}
	}
	for key, value := range attributes {
		o.set(key, value)
	}
	quietly(func() { o.span.AddEvent("vouch.decision", attributes) })
}

func (o operation) failed(err error) { o.set("error.type", errorName(err)) }

func (o operation) end() {
	if o.span != nil {
		quietly(o.span.End)
	}
}

// -- the spans -------------------------------------------------------------------

func noGuardSpan(GuardDecision) {}

// startGuardSpan starts the vouch.guard span for a call, and returns what
// finishes it with the decision.
func startGuardSpan(call GuardCall) func(GuardDecision) {
	config := telemetryOn.Load()
	if config == nil {
		return noGuardSpan
	}
	op := startOperation(config, "guard")
	transport := call.Transport
	if transport == "" {
		transport = "function"
	}
	op.set("vouch.guard.transport", label(transport, "<transport>"))
	op.set("vouch.guard.tier", label(call.Tier, "<tier>"))
	action := call.Action
	return func(decision GuardDecision) {
		defer op.end()
		guardSpanDecision(op, config, action, decision)
	}
}

// guardSpanDecision is the decision on the guard's span: the fixed reason, the
// detail only when it is one of the fixed details, and who signed only when
// allowed. A refused call's action is "<action>".
func guardSpanDecision(op operation, config *telemetryConfig, action string, d GuardDecision) {
	if d.Allowed {
		op.set("vouch.intent.action", ShowableAction(action))
	} else {
		op.set("vouch.intent.action", shown.ActionStandIn)
	}
	detail := d.Detail
	if strings.HasPrefix(detail, GuardDetailTemplate+": ") {
		detail = GuardDetailTemplate
	}
	if detail != GuardDetailTemplate && !guardFixedDetails[detail] {
		detail = ""
	}
	reason := d.Reason
	if !slices.Contains(guardSpanReasons, reason) {
		reason = "refused"
	}
	op.decided(d.Allowed, reason, detail)
	if !d.Allowed {
		if slices.Contains(config.partners, d.Issuer) {
			op.set("vouch.refusal.issuer", d.Issuer)
		}
		return
	}
	op.set("vouch.guard.rule_id", label(d.RuleID, "<rule>"))
	if p := d.Passport; p != nil {
		op.set("vouch.did", label(p.Issuer, "<did>"))
		op.set("vouch.credential.id", label(p.CredentialID, "<credential>"))
	}
}

func traceVerify(ok bool, passport *CredentialPassport, reason string, err error) {
	config := telemetryOn.Load()
	if config == nil {
		return
	}
	op := startOperation(config, "verify")
	defer op.end()
	if err != nil && reason == "" {
		op.failed(err)
		return
	}
	op.decided(ok, reason, "")
	if ok && passport != nil {
		op.set("vouch.did", label(passport.Issuer, "<did>"))
		if action, there := passport.Intent["action"]; there {
			text, isText := action.(string)
			if !isText {
				text = shown.ActionStandIn
			}
			op.set("vouch.intent.action", ShowableAction(text))
		}
		op.set("vouch.credential.id", label(passport.CredentialID, "<credential>"))
		op.set("vouch.proof", proofSuites(passport.RawCredential))
	}
}

func traceLivePass(livePass any, verdict LivePassVerdict, err error) {
	config := telemetryOn.Load()
	if config == nil {
		return
	}
	op := startOperation(config, "live_pass.verify")
	defer op.end()
	if err != nil {
		op.failed(err)
		return
	}
	op.decided(verdict.OK, verdict.Reason, "")
	if !verdict.OK {
		return
	}
	object, isObject := livePass.(map[string]any)
	if !isObject {
		var text []byte
		switch v := livePass.(type) {
		case []byte:
			text = v
		case json.RawMessage:
			text = v
		}
		_ = json.Unmarshal(text, &object)
	}
	subject, _ := object["credentialSubject"].(map[string]any)
	for _, each := range [][3]string{{"vouch.did", "id", "<did>"}, {"vouch.heartbeat.session_id", "sessionId", "<session>"}} {
		if value, isText := subject[each[1]].(string); isText {
			op.set(each[0], label(value, each[2]))
		}
	}
}

// startSignSpan starts the vouch.sign span, or vouch.delegate for a grant, and
// returns what finishes it.
func (s *Signer) startSignSpan(opts SignOptions) func(map[string]any, error) {
	config := telemetryOn.Load()
	if config == nil {
		return func(map[string]any, error) {}
	}
	intent := mergeIntent(opts.Intent, opts.Action, opts.Target, opts.Resource)
	delegatee, isGrant := intent["delegatee"].(string)
	kind := "sign"
	if isGrant {
		kind = "delegate"
	}
	op := startOperation(config, kind)
	op.set("vouch.did", label(s.did, "<did>"))
	action, hasAction := intent["action"].(string)
	if hasAction {
		op.set("vouch.intent.action", ShowableAction(action))
	}
	if isGrant {
		op.set("vouch.delegation.delegatee", label(delegatee, "<did>"))
	}
	return func(credential map[string]any, err error) {
		defer op.end()
		if err != nil {
			// A refused signing shows no text the caller chose.
			if hasAction {
				op.set("vouch.intent.action", shown.ActionStandIn)
			}
			if isGrant {
				op.set("vouch.delegation.delegatee", "<did>")
			}
			op.failed(err)
			return
		}
		if id, isText := credential["id"].(string); isText {
			op.set("vouch.credential.id", label(id, "<credential>"))
		} else if credential["id"] != nil {
			op.set("vouch.credential.id", "<credential>")
		}
		op.set("vouch.proof", proofSuites(credential))
	}
}

var guardSpanReasons = []string{
	GuardReasonNoCredential, GuardReasonNotReadable, "request body too large", GuardReasonUntrustedIssuer,
	GuardReasonDidNotVerify, GuardReasonMismatch, GuardReasonAlreadyUsed, GuardReasonRevoked, GuardReasonSuspended,
	GuardReasonStatusUnavailable, GuardReasonGrantRevoked, GuardReasonGrantSuspended,
	GuardReasonGrantStatusUnavailable, GuardReasonNotProtected, "too many credential checks in progress",
	"too many credential checks in progress for this issuer", GuardReasonNoSession, GuardReasonLowTrust,
	GuardReasonAuthorityNotFresh, GuardReasonIntentNotFresh,
	"unknown did", "no matching rule", "resource outside scope", "invalid resource", "malformed rules",
}
