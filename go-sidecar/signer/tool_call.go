// Checking an MCP tools/call, and the resource a call's arguments make.
//
// The agent that signs a call and the server that checks it work out the
// resource the same way, so both come to the same text: by default the RFC 8785
// JSON of the arguments, or a template such as "reports/{path}" filled from
// them. Every language does it like this (vouch/_template.py and
// vouch/guard/mcp.py, packages/sdk-ts/src/template.ts), and
// test-vectors/resource-template holds the shared cases.

package signer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
)

// Where an MCP tools/call carries what a guard reads, in its _meta.
const (
	// CredentialMetaKey holds the call's credential.
	CredentialMetaKey = "com.vouch-protocol/credential"
	// LivePassMetaKey holds a live pass.
	LivePassMetaKey = "com.vouch-protocol/live-pass"
	// SessionProofMetaKey holds the session proof of a call under a card
	// counted at a vitals service.
	SessionProofMetaKey = "com.vouch-protocol/session-proof"
	// credentialArgument is the argument that carries the credential for a
	// client that cannot send _meta. It is never part of what is signed.
	credentialArgument = "credential"
)

// The details of a call whose resource cannot be worked out, word for word the
// Python and TypeScript ones. What did not fit follows GuardDetailTemplate,
// after a colon.
const (
	GuardDetailNotCanonical = "arguments cannot be canonicalized"
	GuardDetailTemplate     = "an argument does not fit the resource template"
	// GuardDetailNewRound is added when a later round of a call comes with no
	// credential of its own.
	GuardDetailNewRound = "each round of a call needs a new credential"
	// GuardReasonNotProtected, with GuardDetailOwnCredential, refuses a call
	// that sends a "credential" the tool takes for itself.
	GuardReasonNotProtected  = "tool is not protected"
	GuardDetailOwnCredential = "the tool has a `credential` argument of its own, and the guard reads the caller's " +
		"credential there: remove the tool's argument or give it another name"
)

// ToolCallOptions says how the calls to one tool are checked.
type ToolCallOptions struct {
	// Resource says what a call acts on, as a template filled from its
	// arguments: "customers/{id}". A grant for "customers" then covers it.
	// Left empty, a credential is for exactly the call's arguments.
	//
	// A signature does not cover an argument the template does not name. Name
	// every one that matters.
	Resource string
	// Amount names the argument that holds what a call spends, so that a
	// spending cap in the caller's grant holds for it: the credential must
	// state the same amount.
	Amount string
	// InputSchema is the tool's input schema, as the server lists it: JSON
	// text, or anything that encodes to it. With it, an argument the call
	// leaves out counts with the tool's default.
	InputSchema any
	// Call is what else the server knows about the call: its Target or Tier,
	// or the workspace it came from (spiffe.PeerReader.CallFromRequest). The
	// rest of it comes from the call's params.
	Call GuardCall
}

// ToolCallDecision is the guard's answer for one tools/call.
type ToolCallDecision struct {
	GuardDecision
	// Name is the tool the call is for. Run that one, and no other.
	Name string
	// Arguments are the arguments that were checked, as a JSON object: the ones
	// sent, with the tool's defaults for the rest, and without the credential.
	// Hand the tool these, and nothing else. Nil when the call is refused.
	Arguments json.RawMessage
}

// CheckToolCall decides one MCP tools/call. params is the request's params
// object: its JSON text ([]byte or string), or an MCP library's own value for
// it, which must encode to that JSON.
//
//	d := gate.CheckToolCall(params, signer.ToolCallOptions{Resource: "customers/{id}"})
//	if !d.Allowed {
//		return toolError(d.RefusalText(d.Name)) // says why, and what to do next
//	}
//	return readCustomer(d.Arguments)
//
// The credential comes in the call's _meta, or in its "credential" argument.
// The credential's action is the tool's name.
//
// Params that name a thing twice, in one spelling or in two that differ only in
// letter case ("arguments" and "Arguments"), are refused: the check could read
// one and the tool the other.
func (g *Guard) CheckToolCall(params any, opts ToolCallOptions) ToolCallDecision {
	read, problem := readToolCall(params)
	call := opts.Call
	call.Action, call.Resource, call.Amount, call.LivePass = read.name, "", nil, read.livePass
	call.SessionProof = read.sessionProof
	if problem != "" {
		decision := g.concluded(call, "-", nil, func() GuardDecision {
			d := guardDeny(GuardReasonMismatch, GuardDetailNotCanonical)
			d.Note = problem
			return d
		})
		return ToolCallDecision{GuardDecision: decision, Name: read.name}
	}
	args := callArguments{sent: read.arguments, resource: opts.Resource, amount: opts.Amount, problem: read.problem}
	schema := readSchema(opts.InputSchema)
	args.defaults, args.names = schema.defaults, schema.names
	call.takes, call.takesAny = schema.takes, schema.takesAny
	if args.problem == nil {
		args.problem = schema.problem
	}
	out := ToolCallDecision{Name: read.name}
	if schema.ownCredential && read.bothPlaces {
		out.GuardDecision = g.concluded(call, "-", nil, func() GuardDecision {
			return guardDeny(GuardReasonNotProtected, GuardDetailOwnCredential)
		})
		return out
	}
	// The arguments the tool runs with, read before the decision, so that the
	// decision recorded and logged is the one the caller gets.
	counted, countedErr := core.Marshal(args.counted())
	if countedErr != nil && args.problem == nil { // they were read from JSON a moment ago
		args.problem = countedErr
	}
	out.GuardDecision = g.checkArguments(read.credential, call, args, func(d *GuardDecision) {
		if read.laterRound && (d.Reason == GuardReasonNoCredential || d.Reason == GuardReasonAlreadyUsed) {
			d.Detail = strings.TrimPrefix(d.Detail+"; "+GuardDetailNewRound, "; ")
		}
	})
	if out.Allowed {
		out.Arguments = counted
	}
	return out
}

// RefusalText is the refusal a tool sends back, as JSON:
// {"error":"refused","reason":...,"tool":...,"detail":...,"help":...}. The
// Python and TypeScript servers send the same.
func (d GuardDecision) RefusalText(tool string) string {
	text, _ := core.Marshal(struct {
		Error  string `json:"error"`
		Reason string `json:"reason"`
		Tool   string `json:"tool"`
		Detail string `json:"detail,omitempty"`
		Help   string `json:"help,omitempty"`
	}{"refused", d.Reason, tool, d.Detail, d.Help})
	return string(text)
}

// CallResource is the resource to sign for a call with these arguments, the one
// a guard works out for it: the RFC 8785 JSON of all of them, or with a
// template ("customers/{id}") the template filled from them. arguments is a
// JSON object: its text, or a value that encodes to one, such as a map or a
// struct.
func CallResource(arguments any, template string) (string, error) {
	text, err := jsonText(arguments)
	if err != nil {
		return "", err
	}
	args, err := readArguments(text)
	if err != nil {
		return "", err
	}
	delete(args, credentialArgument)
	if err := checkTemplate(template); err != nil {
		return "", err
	}
	return resourceOf(args, template)
}

// -- the check ---------------------------------------------------------------------

// callArguments is what a call's resource and amount come from.
type callArguments struct {
	sent     map[string]any // as the caller sent them, without the credential
	defaults map[string]any // the tool's, for what the caller left out
	names    []string       // the arguments the tool takes, nil when not known
	resource string         // the template, "" for all the arguments
	amount   string         // the argument that holds what the call spends, or ""
	problem  error          // why they cannot be read, when they cannot
}

// noResource is no resource a credential can hold: it is not UTF-8, and the
// text of a credential always is.
const noResource = "\xff"

// checkArguments is Check for a call whose resource comes from its arguments.
// then sees the decision before it is logged.
func (g *Guard) checkArguments(credential any, call GuardCall, args callArguments, then func(*GuardDecision)) GuardDecision {
	text, asSent, err := args.read()
	shown := argumentsDigest(args)
	if named := text + " " + shown; err == nil && args.resource != "" && len(named) <= 128 && printableASCII(text) {
		shown = named
	}
	if args.amount != "" {
		spends := args.spends()
		call.Amount = &spends
	}
	// The audit trail shows the resource a template made when it is short
	// plain text, as the core's rule for every SDK says, and never the
	// arguments themselves.
	var made *string
	if err == nil && args.resource != "" && shownResource(text) {
		made = &text
	}
	return g.concluded(call, shown, made, func() GuardDecision {
		d := g.decideResource(credential, g.withJobResource(credential, call, args), text, asSent, err)
		if then != nil && !d.Allowed {
			then(&d)
		}
		return d
	})
}

// withJobResource gives the call the arguments its credential signed, and the
// credential's claimed resource when it is the job call resource of exactly
// those arguments. A signer may sign the arguments as the tool gets them (the
// tool's defaults filled in) or as they were sent, as every SDK's guard
// accepts. The card's lines are checked on the arguments signed: one the call
// leaves out that a line rules on is refused by the core, so a tool's own
// default never slips past a line.
func (g *Guard) withJobResource(credential any, call GuardCall, args callArguments) GuardCall {
	if args.problem != nil {
		return call
	}
	call.Arguments = args.counted()
	parsed, _, _ := g.parse(credential)
	subject, _ := parsed["credentialSubject"].(map[string]any)
	intent, _ := subject["intent"].(map[string]any)
	claimed, _ := intent["resource"].(string)
	if jobResourceFor(claimed, call.Arguments) != "" {
		call.jobResource = claimed
	} else if args.sent != nil && jobResourceFor(claimed, args.sent) != "" {
		call.Arguments, call.jobResource = args.sent, claimed
	}
	return call
}

// decideResource decides a call for the resource its arguments make, or refuses
// it for the reason they make none. A credential counts too when it is for the
// arguments as they were sent, before the tool's defaults were filled in: it is
// the same call.
func (g *Guard) decideResource(credential any, call GuardCall, text, asSent string, problem error) GuardDecision {
	if problem != nil {
		return g.unreadable(credential, call, problem)
	}
	call.Resource = text
	if asSent != text && g.signedFor(credential, asSent) {
		call.Resource = asSent
	} else if call.jobResource != "" {
		// A call under a job card signs the hash of its arguments, under the
		// card's resource. The job step checks the card id against the card.
		call.Resource = call.jobResource
	}
	return g.decide(credential, call)
}

// concluded is what Check does around a decision: a panic refuses, a refusal
// gets its help, the decision is recorded, and one line is logged. The line
// shows shown for the call, and the audit trail made (the resource a template
// made, or nil): never the arguments themselves.
func (g *Guard) concluded(call GuardCall, shown string, made *string, decide func() GuardDecision) (decision GuardDecision) {
	end := startGuardSpan(call)
	defer func() {
		if r := recover(); r != nil {
			decision = guardDeny(GuardReasonDidNotVerify, GuardDetailFailed)
			decision.Note = "panic"
		}
		if !decision.Allowed && decision.Help == "" {
			decision.Help, _ = help.For(decision.Reason, decision.Detail)
		}
		decision = g.recorded(decision, auditCall{action: call.Action, made: made, tool: true})
		call.Resource = shown
		g.log(decision, call)
		end(decision)
	}()
	return decide()
}

// unreadable refuses a call whose resource cannot be worked out. Who is calling
// comes first, as for every call: a stranger hears that it is not trusted. The
// guard is asked about a resource nothing can be signed for, so its answer is
// never a yes.
func (g *Guard) unreadable(credential any, call GuardCall, why error) GuardDecision {
	call.Resource = noResource
	d := g.decide(credential, call)
	if !d.Allowed && d.Reason != GuardReasonMismatch {
		return d
	}
	refused := guardDeny(GuardReasonMismatch, GuardDetailNotCanonical)
	refused.Issuer, refused.Note = d.Issuer, "ValueError"
	var template *templateError
	switch {
	case errors.As(why, &template):
		refused.Detail, refused.Note = GuardDetailTemplate+": "+template.why, "TemplateError"
	case errors.Is(why, errSchema):
		refused.Note = why.Error() // the server's own mistake: say so in its log
	}
	return refused
}

// signedFor reports whether the credential claims this resource.
func (g *Guard) signedFor(raw any, resource string) bool {
	credential, _, _ := g.parse(raw)
	subject, _ := credential["credentialSubject"].(map[string]any)
	intent, _ := subject["intent"].(map[string]any)
	claimed, isText := intent["resource"].(string)
	return isText && claimed == resource
}

// read works out the resource, with the tool's defaults filled in and as the
// caller sent the arguments.
func (a callArguments) read() (text, asSent string, err error) {
	if a.problem != nil {
		return "", "", a.problem
	}
	if err := checkTemplate(a.resource); err != nil {
		return "", "", err
	}
	if a.resource == "" {
		if text, err = resourceOf(a.counted(), ""); err == nil {
			asSent, err = resourceOf(a.sent, "")
		}
		return text, asSent, err
	}
	fields := fieldNames(a.resource)
	if len(fields) == 0 && (len(a.names) > 0 || (a.names == nil && len(a.sent) > 0)) {
		// One credential would cover every call to the tool.
		return "", "", &templateError{"the resource template names none of the tool's arguments"}
	}
	for _, field := range fields {
		if other, found := a.otherSpelling(field); found {
			return "", "", &templateError{fmt.Sprintf("the argument '%s' differs from {%s} only in letter case", other, field)}
		}
	}
	values := map[string]any{}
	for _, field := range fields {
		values[field] = a.value(field)
	}
	text, err = resourceOf(values, a.resource)
	return text, text, err
}

// counted is what the tool runs with: the arguments sent, and the tool's
// default for each one left out.
func (a callArguments) counted() map[string]any {
	out := map[string]any{}
	for name, value := range a.defaults {
		out[name] = value
	}
	for name, value := range a.sent {
		out[name] = value
	}
	return out
}

// value is one argument by name, as the tool gets it: nil when there is none,
// or when the tool does not take it and so would never read it.
func (a callArguments) value(name string) any {
	if a.names != nil && !slices.Contains(a.names, name) {
		return nil
	}
	return a.counted()[name]
}

// otherSpelling finds an argument sent under another spelling of name, one that
// differs only in letter case. Go reads such an argument into the same struct
// field, so the tool could run with a value nobody checked.
func (a callArguments) otherSpelling(name string) (string, bool) {
	for sent := range a.sent {
		if sent != name && strings.EqualFold(sent, name) {
			return sent, true
		}
	}
	return "", false
}

// spends is what the call spends, or NaN, which the guard refuses, when its
// arguments do not say it as a number.
func (a callArguments) spends() float64 {
	if _, found := a.otherSpelling(a.amount); found {
		return math.NaN()
	}
	number, isNumber := a.value(a.amount).(json.Number)
	if !isNumber {
		return math.NaN()
	}
	value, err := number.Float64()
	if err != nil {
		return math.NaN()
	}
	return value
}

// argumentsDigest is what a log line shows for a call's arguments: a digest,
// never the values.
func argumentsDigest(args callArguments) string {
	text, err := resourceOf(args.sent, "")
	if err != nil || args.problem != nil {
		return "args=-"
	}
	sum := sha256.Sum256([]byte(text))
	return "args=sha256:" + hex.EncodeToString(sum[:])[:16]
}

// -- reading a tools/call ------------------------------------------------------------

// toolCall is one tools/call, read.
type toolCall struct {
	name         string
	credential   any            // nil when none was sent
	livePass     any            // nil when none was sent
	sessionProof any            // nil when none was sent
	arguments    map[string]any // without the credential
	bothPlaces   bool           // a credential came in _meta, and an argument of that name too
	laterRound   bool           // it answers a question the tool asked
	problem      error          // why the arguments cannot be read, when they cannot
}

// readToolCall reads the params of a tools/call. The second value says why they
// cannot be read at all, for the log.
func readToolCall(params any) (toolCall, string) {
	const unreadable = "the params are not a tools/call this guard can read"
	var out toolCall
	raw, err := jsonText(params)
	if err != nil {
		return out, unreadable
	}
	found := pyjson.Check(raw, pyjson.Options{})
	if found != pyjson.None && found != pyjson.NotUnicode {
		return out, unreadable
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return out, unreadable
	}
	for key := range fields {
		for _, known := range []string{"name", "arguments", "_meta"} {
			if key != known && strings.EqualFold(key, known) {
				return out, unreadable
			}
		}
	}
	if json.Unmarshal(fields["name"], &out.name) != nil || out.name == "" {
		out.name = ""
		return out, unreadable
	}
	var meta, args map[string]json.RawMessage
	_ = json.Unmarshal(fields["_meta"], &meta) // anything but an object holds no credential
	if text := fields["arguments"]; isGiven(text) && json.Unmarshal(text, &args) != nil {
		out.problem = errors.New("the arguments are not an object")
	}
	argument := sentValue(args[credentialArgument])
	if out.credential = sentValue(meta[CredentialMetaKey]); out.credential == nil {
		out.credential = argument
	} else {
		out.bothPlaces = argument != nil
	}
	if livePass := meta[LivePassMetaKey]; sentValue(livePass) != nil {
		out.livePass = livePass
	}
	if proof := meta[SessionProofMetaKey]; sentValue(proof) != nil {
		out.sessionProof = proof
	}
	out.laterRound = isGiven(fields["inputResponses"]) || isGiven(fields["requestState"])
	if out.problem != nil {
		return out, ""
	}
	if found == pyjson.NotUnicode {
		// Half of a character has no UTF-8 form, so it cannot be signed.
		out.problem = errors.New("the call holds half of a Unicode character")
		return out, ""
	}
	if args != nil {
		out.arguments, out.problem = readArguments(fields["arguments"])
		delete(out.arguments, credentialArgument)
	}
	return out, ""
}

// isGiven reports whether a member is there, and is not null.
func isGiven(raw json.RawMessage) bool { return len(raw) > 0 && string(raw) != "null" }

// sentValue is a value as the guard takes a credential: the text it was sent
// as, or the text a JSON string holds. Nil when nothing was sent: no member,
// null, or "".
func sentValue(raw json.RawMessage) any {
	if !isGiven(raw) {
		return nil
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return []byte(raw)
	}
	if text == "" {
		return nil
	}
	return text
}

// jsonText is a value as JSON text: text as it is, anything else encoded.
func jsonText(value any) ([]byte, error) {
	switch v := value.(type) {
	case []byte:
		return bytes.TrimSpace(v), nil
	case json.RawMessage:
		return bytes.TrimSpace(v), nil
	case string:
		return bytes.TrimSpace([]byte(v)), nil
	}
	if err := plainJSON(value); err != nil {
		return nil, err
	}
	return core.Marshal(value)
}

// readArguments reads a JSON object, with each number as it was written.
func readArguments(text []byte) (map[string]any, error) {
	if pyjson.Check(text, pyjson.Options{}) != pyjson.None {
		return nil, errors.New("the arguments are not a JSON object with plain text in it, each name once")
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	var args map[string]any
	if err := decoder.Decode(&args); err != nil {
		return nil, err
	}
	return args, nil
}

// errSchema is an input schema that says nothing readable.
var errSchema = errors.New("the tool's input schema is not a JSON object")

// inputSchema is what a tool's input schema says about its arguments.
type inputSchema struct {
	defaults map[string]any // of each argument that has one
	names    []string       // of them all, nil when the schema lists none
	// takes is the same names, never nil for a schema that can be read.
	// takesAny: the tool takes others too, or there is no schema to say.
	takes    []string
	takesAny bool
	// ownCredential: the tool takes an argument named "credential" for itself,
	// as any schema that lists one says, as in Python and the core.
	ownCredential bool
	problem       error
}

func readSchema(schema any) inputSchema {
	if schema == nil {
		return inputSchema{takesAny: true}
	}
	text, err := jsonText(schema)
	if err != nil {
		return inputSchema{problem: errSchema}
	}
	whole, err := readArguments(text)
	if err != nil {
		return inputSchema{problem: errSchema}
	}
	properties, _ := whole["properties"].(map[string]any)
	out := inputSchema{defaults: map[string]any{}, takes: []string{}}
	for name, value := range properties {
		field, _ := value.(map[string]any)
		if name == credentialArgument {
			out.ownCredential = true
			continue
		}
		out.names = append(out.names, name)
		out.takes = append(out.takes, name)
		if field["default"] != nil {
			out.defaults[name] = field["default"]
		}
	}
	for _, name := range []string{"additionalProperties", "patternProperties", "$ref", "allOf", "anyOf", "oneOf"} {
		// {} as additionalProperties takes anything, as true does.
		if said := whole[name]; said != nil && said != false {
			out.takesAny = true
		}
	}
	return out
}

// -- the resource -----------------------------------------------------------------

// templateError says why a call's arguments do not fit its template.
type templateError struct{ why string }

func (e *templateError) Error() string { return e.why }

var templateField = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// elsewhere is a value that names a place of its own, wherever it is put: an
// absolute path, a drive letter ("C:") or a web address.
var elsewhere = regexp.MustCompile(`^(?:[/\\]|[A-Za-z]:|(?:[Hh][Tt][Tt][Pp][Ss]?|[Ww][Ss][Ss]?|[Ff][Tt][Pp]|[Ff][Ii][Ll][Ee]):|[A-Za-z][A-Za-z0-9+.-]*://)`)

// fieldNames are the arguments a template names.
func fieldNames(template string) []string {
	var names []string
	for _, m := range templateField.FindAllStringSubmatch(template, -1) {
		names = append(names, m[1])
	}
	return names
}

// checkTemplate refuses a template that could not work. "" is none.
func checkTemplate(template string) error {
	if strings.ContainsAny(templateField.ReplaceAllString(template, ""), "{}") {
		return &templateError{fmt.Sprintf("the resource template '%s' may hold text and {name} fields only", template)}
	}
	if strings.Contains(template, "}{") {
		return &templateError{fmt.Sprintf("put a character such as / between the fields of the resource template '%s', "+
			"so that one text stands for one call", template)}
	}
	return nil
}

// wideNumber says why a whole number outside 64 bits is refused.
const wideNumber = "is a whole number outside the range every language reads exactly (-2**63 to 2**64 - 1), " +
	"so it could stand for another number"

// isWide reports whether a whole number outside 64 bits sits anywhere in value.
func isWide(value any) bool {
	switch v := value.(type) {
	case json.Number:
		if strings.ContainsAny(string(v), ".eE") {
			return false
		}
		_, signed := strconv.ParseInt(string(v), 10, 64)
		_, unsigned := strconv.ParseUint(string(v), 10, 64)
		return signed != nil && unsigned != nil
	case []any:
		return slices.ContainsFunc(v, isWide)
	case map[string]any:
		for _, item := range v {
			if isWide(item) {
				return true
			}
		}
	}
	return false
}

// resourceOf is the resource for these arguments, as readArguments read them.
func resourceOf(args map[string]any, template string) (string, error) {
	if template != "" {
		return fillTemplate(template, args)
	}
	if isWide(args) {
		return "", errors.New("an argument " + wideNumber)
	}
	if args == nil {
		args = map[string]any{}
	}
	return CanonicalizeString(args)
}

// fillTemplate fills the {name} fields of a template from a call's arguments.
// What stands before a field stays in charge of it, and one text stands for one
// call, so a value that would break either is refused.
func fillTemplate(template string, args map[string]any) (string, error) {
	refuse := func(format string, a ...any) (string, error) {
		return "", &templateError{fmt.Sprintf(format, a...)}
	}
	fields := templateField.FindAllStringSubmatchIndex(template, -1)
	var out strings.Builder
	at := 0
	for i, f := range fields {
		before, name := template[at:f[0]], template[f[2]:f[3]]
		at = f[1]
		last := i+1 == len(fields)
		after := template[at:]
		if !last {
			after = template[at:fields[i+1][0]]
		}
		out.WriteString(before)
		if args[name] == nil {
			return refuse("the template '%s' names {%s}, which this call does not pass", template, name)
		}
		value, err := fieldText(args[name], name)
		if err != nil {
			return "", err
		}
		plain := withoutDropped(value)
		switch {
		case strings.Contains(value, "*"):
			return refuse("{%s} holds '*', which a rule reads as a pattern for many names: a template takes one name", name)
		case dotParts(plain) > 0:
			return refuse("{%s} has a '.' or '..' part, so it may lead out of the rest of '%s': write the path without it", name, template)
		case strings.HasSuffix(before, "/") && elsewhere.MatchString(strings.TrimLeftFunc(plain, isTrimmed)):
			return refuse("{%s} is a place of its own, so it is not under the rest of '%s'", name, template)
		case strings.HasPrefix(after, "/") && (value == "" || strings.HasSuffix(value, "/")):
			return refuse("{%s} leaves an empty part in '%s'", name, template)
		case !last && after == "":
			return refuse("nothing stands between {%s} and the next field in '%s'", name, template)
		}
		if _, size := utf8.DecodeRuneInString(after); !last && strings.Contains(value, after[:size]) {
			return refuse("{%s} holds '%s', which ends that field in '%s': put {%s} last in it", name, after[:size], template, name)
		}
		out.WriteString(value)
	}
	out.WriteString(template[at:])
	filled := out.String()
	// What the author wrote in the template itself is the author's business.
	if dotParts(withoutDropped(filled)) > dotParts(templateField.ReplaceAllString(template, "x")) {
		return refuse("these arguments give '%s' a '.' or '..' part", template)
	}
	if filled == "" {
		return refuse("the template gives no text for these arguments")
	}
	return filled, nil
}

// fieldText is one argument as a template shows it: text as it is, a number,
// true or false as JSON writes them.
func fieldText(value any, name string) (string, error) {
	switch v := value.(type) {
	case string:
		return v, nil
	case bool:
		return strconv.FormatBool(v), nil
	case []any:
		return "", &templateError{fmt.Sprintf("{%s} is a list, and a template takes text, a number, or true or false", name)}
	case json.Number:
		if isWide(v) {
			return "", &templateError{fmt.Sprintf("{%s} %s", name, wideNumber)}
		}
		text, err := CanonicalizeJSON([]byte(v))
		if err != nil {
			return "", &templateError{fmt.Sprintf("{%s} is a number JSON cannot hold", name)}
		}
		return string(text), nil
	}
	return "", &templateError{fmt.Sprintf("{%s} is an object, and a template takes text, a number, or true or false", name)}
}

// withoutDropped is text without the control characters, which a URL parser
// drops wherever they stand.
func withoutDropped(text string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, text)
}

// isTrimmed reports the white space a schema or a URL parser may trim off a
// value's ends.
func isTrimmed(r rune) bool {
	switch r {
	case 0x20, 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200b
}

// dotParts counts the "." and ".." parts of text. One program ends a part at
// "/", the next also at "\", "?", "#" or ";", and some read "%2e" and "%2f"
// first, also when the "%" is written "%25". White space around the dots does
// not count.
func dotParts(text string) int {
	count := 0
	for at := 0; at <= len(text); {
		if end, found := dotPart(text, at); found {
			count++
			at = end
			continue
		}
		at++
	}
	return count
}

// dotPart reads one "." or ".." part whose divider (or the start of the text)
// is at this place, and says where its dots and white space end.
func dotPart(text string, at int) (int, bool) {
	if at == 0 {
		if end, found := dots(text, 0); found {
			return end, true
		}
	}
	size := divider(text[at:])
	if size == 0 {
		return 0, false
	}
	return dots(text, at+size)
}

func dots(text string, at int) (int, bool) {
	at += len(text[at:]) - len(strings.TrimLeftFunc(text[at:], isTrimmed))
	found := 0
	for ; found < 2; found++ {
		size := encoded(text[at:], "2e")
		if strings.HasPrefix(text[at:], ".") {
			size = 1
		}
		if size == 0 {
			break
		}
		at += size
	}
	at += len(text[at:]) - len(strings.TrimLeftFunc(text[at:], isTrimmed))
	return at, found > 0 && (at == len(text) || divider(text[at:]) > 0)
}

// divider is the length of what ends a part at the start of text, or 0.
func divider(text string) int {
	if text != "" && strings.IndexByte(`/\?#;`, text[0]) >= 0 {
		return 1
	}
	return max(encoded(text, "2f"), encoded(text, "5c"))
}

// encoded is the length of a percent-encoded character at the start of text,
// encoded once or more ("%2e", "%252e"), or 0.
func encoded(text, hexadecimal string) int {
	if !strings.HasPrefix(text, "%") {
		return 0
	}
	at := 1
	for strings.HasPrefix(text[at:], "25") {
		at += 2
	}
	if len(text) < at+2 || !strings.EqualFold(text[at:at+2], hexadecimal) {
		return 0
	}
	return at + 2
}
