// OpenAI tool calls: the credential for one function a model asked for. The
// Python reference is vouch.guard.openai.

package signer

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
)

// OpenAIToolCallOptions says what a model's tool call acts on and spends.
type OpenAIToolCallOptions struct {
	// Resource is a template filled from the arguments, such as
	// "reports/{path}". Left empty, a credential is for exactly the arguments.
	Resource string
	// Amount is the name of the argument that holds what a call spends.
	Amount string
}

// The most that the arguments of a tool call may nest lists and objects.
const maxArgumentNesting = 64

// Why no resource could be made of a tool call's arguments.
const (
	wideField            = "holds a whole number outside the 64-bit range, which has no exact JSON reading: write it as text"
	argumentsNotObject   = "arguments are not an object"
	argumentNamedTwice   = "an argument is named twice"
	argumentsTooDeep     = "arguments are nested too deeply"
	argumentsNotJSON     = "arguments are not JSON"
	argumentsTwoReadings = "arguments can be read in two ways"
)

// CheckOpenAIToolCall decides whether credential authorises one tool call that
// an OpenAI model asked for. toolCall is the call as the API gives it, from
// Chat Completions or from the Responses API: its JSON text, or a value that
// encodes to it. The call is signed for the function's name and the RFC 8785
// JSON of its arguments, or for what opts.Resource makes of them. A call under
// a job card is signed for the hash of its arguments, as SignCall signs it.
//
// Run the function only when the answer is allowed, and run it with
// Arguments: they are the ones that were checked. An argument called
// "credential" is taken out.
func (g *Guard) CheckOpenAIToolCall(toolCall, credential any, opts OpenAIToolCallOptions) ToolCallDecision {
	name, written, readable := openAIFunction(toolCall)
	out := ToolCallDecision{Name: name}
	call := GuardCall{Action: name, Transport: "openai"}
	if name == "" {
		call.Action = "-"
	}
	var arguments map[string]any
	problem := argumentsNotObject
	if readable {
		arguments, problem = openAIArguments(written)
	}
	if problem != "" {
		call.resourceError = problem
		out.GuardDecision = g.Check(credential, call)
		return out
	}
	delete(arguments, credentialArgument)
	args := callArguments{sent: arguments, resource: opts.Resource, amount: opts.Amount}
	text, _, err := args.read()
	var template *templateError
	switch {
	case err == nil:
		call.Resource = text
	case errors.As(err, &template):
		call.resourceError = "TemplateError: " + template.why
	case isWide(arguments):
		call.resourceError = "WholeNumber: an argument " + wideField
	default:
		call.resourceError = "ValueError"
	}
	if opts.Amount != "" {
		spends := args.spends()
		call.Amount = &spends
	}
	call.logArgs = argumentsDigest(args)
	call = g.withJobResource(credential, call, args)
	// The arguments the function runs with, read before the decision, so
	// that the decision recorded and logged is the one the caller gets.
	encoded, encodeErr := core.Marshal(arguments)
	// The audit trail shows the action alone, as the log does, and never the
	// arguments.
	out.GuardDecision = g.concluded(call, call.logArgs, nil, func() GuardDecision {
		if encodeErr != nil { // they were read from JSON a moment ago
			return guardDeny(GuardReasonMismatch, GuardDetailNotCanonical)
		}
		return g.decideResource(credential, call, call.Resource, call.Resource, nil)
	})
	if out.Allowed {
		out.Arguments = encoded
	}
	return out
}

// openAIFunction is the function's name, and its arguments as the model wrote
// them. readable is false for a call with no function name.
func openAIFunction(toolCall any) (name string, written json.RawMessage, readable bool) {
	text, err := jsonText(toolCall)
	if err != nil || pyjson.Depth(text) > 1000 {
		return "", nil, false
	}
	if found := pyjson.Check(text, pyjson.Options{}); found != pyjson.None && found != pyjson.NotUnicode {
		return "", nil, false
	}
	var call map[string]json.RawMessage
	if json.Unmarshal(text, &call) != nil {
		return "", nil, false
	}
	function := call
	if inner, there := call["function"]; there {
		function = nil
		if json.Unmarshal(inner, &function) != nil || function == nil {
			return "", nil, false
		}
	}
	if json.Unmarshal(function["name"], &name) != nil || name == "" {
		return "", nil, false
	}
	return name, function["arguments"], true
}

// openAIArguments reads the arguments of a tool call, or says why they are not
// used. The model writes them as JSON text. Blank text stands for itself, as
// {"_raw": text}.
func openAIArguments(written json.RawMessage) (map[string]any, string) {
	if !isGiven(written) {
		return map[string]any{}, ""
	}
	text := []byte(written)
	switch text[0] {
	case '{':
	case '[':
		return nil, argumentsNotObject
	case '"':
		var inner string
		if json.Unmarshal(written, &inner) != nil {
			return nil, argumentsNotJSON
		}
		text = []byte(inner)
	default: // a number, true or false stands for its own text
		return map[string]any{"_raw": pythonText(written)}, ""
	}
	if pyjson.Depth(text) > maxArgumentNesting {
		return nil, argumentsTooDeep
	}
	switch pyjson.Check(text, pyjson.Options{}) {
	case pyjson.None:
	case pyjson.NotObject:
		return nil, argumentsNotObject
	case pyjson.Repeat:
		return nil, argumentNamedTwice
	default:
		switch {
		case namesAThingTwice(string(text)):
			return nil, argumentNamedTwice
		case someReaderTakes(text):
			return nil, argumentsTwoReadings
		case strings.TrimFunc(string(text), isPythonSpace) != "":
			return nil, argumentsNotJSON
		}
		return map[string]any{"_raw": string(text)}, ""
	}
	args, err := readArguments(text)
	if err != nil {
		return nil, argumentsNotJSON
	}
	return args, ""
}

// pythonText is str() of a JSON number or boolean.
func pythonText(written json.RawMessage) string {
	switch string(written) {
	case "true":
		return "True"
	case "false":
		return "False"
	}
	return pythonNumber(json.Number(written))
}

// someReaderTakes reports whether a JSON reader that is less strict takes text:
// one that knows NaN, or lets half a letter pass.
func someReaderTakes(text []byte) bool {
	if json.Valid(text) {
		return true
	}
	plain := strings.ReplaceAll(strings.ReplaceAll(string(text), `\\`, ""), `\"`, "")
	for i, piece := range strings.Split(plain, `"`) {
		if i%2 == 0 && (strings.Contains(piece, "NaN") || strings.Contains(piece, "Infinity")) {
			return true
		}
	}
	return false
}

// namesAThingTwice reports whether an object anywhere in text has two members
// of one name, also when the text is no JSON as a whole. A name is a text in
// quotes with a ":" after it.
func namesAThingTwice(text string) bool {
	var open []map[string]bool
	for {
		at := strings.IndexAny(text, `{}"`)
		if at < 0 {
			return false
		}
		mark := text[at]
		text = text[at+1:]
		switch mark {
		case '{':
			open = append(open, map[string]bool{})
		case '}':
			if len(open) > 0 {
				open = open[:len(open)-1]
			}
		default:
			end, escaped := -1, false
			for i := 0; i < len(text); i++ {
				if text[i] == '"' && !escaped {
					end = i
					break
				}
				escaped = text[i] == '\\' && !escaped
			}
			if end < 0 {
				return false
			}
			quoted := text[:end]
			text = text[end+1:]
			var name string
			if json.Unmarshal([]byte(`"`+quoted+`"`), &name) != nil {
				name = quoted
			}
			after := strings.TrimLeft(text, " \t\n\r")
			if strings.HasPrefix(after, ":") && len(open) > 0 {
				names := open[len(open)-1]
				if names[name] {
					return true
				}
				names[name] = true
			}
		}
	}
}

// isPythonSpace is str.isspace.
func isPythonSpace(r rune) bool {
	return slices.Contains([]rune{0x20, 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000}, r) ||
		(r >= 0x09 && r <= 0x0d) || (r >= 0x1c && r <= 0x1f) || (r >= 0x2000 && r <= 0x200a)
}
