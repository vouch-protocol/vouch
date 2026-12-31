package signer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// CallNotSent is a call to a guarded MCP server that was not sent, so the
// server never saw it. Why says why, and what to do.
type CallNotSent struct{ Why string }

func (e *CallNotSent) Error() string { return e.Why }

// Help is what to do next, or "".
func (e *CallNotSent) Help() string {
	text, _ := help.For(e.Why, "")
	return text
}

// ToolRequest is one tools/call to send.
type ToolRequest struct {
	Name string
	// Arguments are exactly the ones that were signed.
	Arguments json.RawMessage
	// Meta is the _meta, which holds the credential.
	Meta json.RawMessage
	// InputResponses and RequestState are set on a later round only.
	InputResponses json.RawMessage
	RequestState   string
}

// McpSession is your MCP connection to one server. Keep one for the whole
// session: what the server published first is remembered in it.
type McpSession struct {
	// ListTools gives the result of tools/list; cursor is "" for the first page.
	ListTools func(ctx context.Context, cursor string) (json.RawMessage, error)
	// CallTool sends one call and gives its result.
	CallTool func(ctx context.Context, request ToolRequest) (json.RawMessage, error)
	// AnswerInput, when set, answers what a tool asks for on MCP 2.x: it takes
	// inputRequests and gives inputResponses. Each later round is signed afresh.
	AnswerInput func(ctx context.Context, inputRequests json.RawMessage) (json.RawMessage, error)

	mu   sync.Mutex
	seen string
}

// CallOptions says what Call may not work out for itself.
type CallOptions struct {
	// Target is the name the server's policy checks calls against. Left out,
	// it is the one your grant is for. It is never read from the server.
	Target string
	// ParentChain is the grant chain to sign under, root first (one grant is a
	// chain of one). Left out, it is the one the agent holds (a helper's), else
	// the grant VOUCH_GRANT names.
	ParentChain []map[string]any
	// PostQuantum says whether each call carries the post-quantum proof too.
	// nil, the default, means yes: the Ed25519 proof plus the ML-DSA proof.
	// An identity with no ML-DSA key then refuses and says how to add one.
	// Under a job card nil means the Ed25519 proof alone, as SignCall signs it.
	// Bool(true) asks for both there too, and Bool(false) signs with the
	// Ed25519 key alone.
	PostQuantum *bool
}

// identityRule runs one rule of the core and decodes its answer.
func identityRule(request map[string]any) (map[string]json.RawMessage, error) {
	answer, err := core.IdentityRules(request)
	if err != nil {
		return nil, coreError(err)
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(answer, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func textOf(raw json.RawMessage) string {
	var text string
	_ = json.Unmarshal(raw, &text)
	return text
}

// jsonArguments reports arguments that have no JSON form. Go's encoder would
// replace a broken character without a word, so that what is sent would not be
// what the caller wrote.
func jsonArguments(value any, depth int) error {
	if depth > 512 {
		return errors.New("maximum recursion depth exceeded")
	}
	switch v := value.(type) {
	case string:
		if !utf8.ValidString(v) {
			return errors.New("text that is not valid UTF-8")
		}
	case map[string]any:
		for key, one := range v {
			if err := jsonArguments(key, depth+1); err != nil {
				return err
			}
			if err := jsonArguments(one, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, one := range v {
			if err := jsonArguments(one, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// wideFloat reports a whole float64 that JSON cannot carry exactly: one
// outside the 64-bit range, or one from 2^53 up whose shortest digits, which
// encoding/json writes, are not its exact value (2^63 is written
// 9223372036854776000). Python and the core refuse the same.
func wideFloat(f float64) bool {
	if math.IsInf(f, 0) || math.IsNaN(f) || f != math.Trunc(f) {
		return false
	}
	if f >= 18446744073709551616.0 || f < -9223372036854775808.0 {
		return true
	}
	if math.Abs(f) < 9007199254740992.0 {
		return false
	}
	shortest := strconv.FormatFloat(f, 'f', -1, 64)
	return shortest != new(big.Float).SetFloat64(f).Text('f', 0)
}

// wideArgument reports an argument that holds such a float.
func wideArgument(value reflect.Value, depth int) bool {
	if depth > 512 || !value.IsValid() {
		return false
	}
	switch value.Kind() {
	case reflect.Float32, reflect.Float64:
		return wideFloat(value.Float())
	case reflect.Interface, reflect.Pointer:
		return !value.IsNil() && wideArgument(value.Elem(), depth+1)
	case reflect.Map:
		for it := value.MapRange(); it.Next(); {
			if wideArgument(it.Value(), depth+1) {
				return true
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < value.Len(); i++ {
			if wideArgument(value.Index(i), depth+1) {
				return true
			}
		}
	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			field := value.Type().Field(i)
			if field.IsExported() && !strings.HasPrefix(field.Tag.Get("json"), "-") && wideArgument(value.Field(i), depth+1) {
				return true
			}
		}
	}
	return false
}

// grantUnder is the grant a call is signed under, the words that say which it
// is, and whether VOUCH_GRANT named it.
func (a *AgentIdentity) grantUnder(given []map[string]any) ([]map[string]any, string, bool, error) {
	if len(given) > 0 {
		return given, " under the grant", false, nil
	}
	if held := a.heldOwn(); held != nil {
		return held, " under the grant", false, nil
	}
	chain, err := a.grantFor(nil, nil)
	if err != nil {
		return nil, "", false, err
	}
	if chain == nil {
		return nil, "", false, nil
	}
	return chain, " under the grant " + grantEnv + " names", os.Getenv(grantEnv) != "", nil
}

// proofsFor is the PostQuantum option a call is signed with: the core's no for
// a call under a job card, else what the caller chose.
func proofsFor(answer map[string]json.RawMessage, chosen *bool) *bool {
	if string(answer["postQuantum"]) == "false" {
		return Bool(false)
	}
	return chosen
}

// signRequest signs the core's "sign" object with this identity.
func (a *AgentIdentity) signRequest(sign map[string]json.RawMessage, chain []map[string]any, postQuantum *bool) (map[string]any, error) {
	intent := map[string]any{}
	for _, name := range []string{"action", "target", "resource", "amount"} {
		if raw, ok := sign[name]; ok {
			var value any
			if err := json.Unmarshal(raw, &value); err != nil {
				return nil, err
			}
			intent[name] = value
		}
	}
	opts := SignOptions{Intent: intent, ParentChain: chain, PostQuantum: postQuantum}
	if raw, ok := sign["validSeconds"]; ok {
		if err := json.Unmarshal(raw, &opts.ValidSeconds); err != nil {
			return nil, err
		}
	}
	return a.signer.Sign(opts)
}

// Call calls tool on a guarded MCP server: it signs exactly what the server
// publishes for it, then sends it. What comes back is what CallTool gives; a
// refusal by the server comes back the same way. A call that is not sent is a
// *CallNotSent.
func (a *AgentIdentity) Call(ctx context.Context, session *McpSession, tool string, arguments map[string]any, options ...CallOptions) (json.RawMessage, error) {
	if session == nil || session.ListTools == nil || session.CallTool == nil {
		return nil, errors.New("vouch: Call needs an McpSession with ListTools and CallTool")
	}
	if tool == "" {
		return nil, errors.New(`call() takes the tool's name as text, such as "read_customer"`)
	}
	var opts CallOptions
	if len(options) > 0 {
		opts = options[0]
	}
	notSent := func(why string) error { return &CallNotSent{Why: tool + " was not sent: " + why} }
	if arguments == nil {
		arguments = map[string]any{}
	}
	if err := jsonArguments(arguments, 0); err != nil {
		return nil, notSent("an argument has no JSON form (" + err.Error() + ")")
	}
	// Written once, so that nothing the caller changes later counts.
	given, err := core.Marshal(arguments)
	if err != nil {
		return nil, notSent("an argument has no JSON form (" + err.Error() + ")")
	}
	if wideArgument(reflect.ValueOf(arguments), 0) {
		return nil, notSent("an argument " + wideField)
	}
	chain, under, _, err := a.grantUnder(opts.ParentChain)
	if err != nil {
		return nil, notSent(err.Error())
	}
	session.mu.Lock()
	defer session.mu.Unlock()

	var answer map[string]json.RawMessage
	for listed := false; ; listed = true {
		request := map[string]any{"fn": "toolCall", "tool": tool, "arguments": json.RawMessage(given), "listed": listed, "postQuantum": opts.PostQuantum}
		if session.seen != "" {
			request["seen"] = session.seen
		}
		if opts.Target != "" {
			request["target"] = opts.Target
		}
		if chain != nil {
			request["parentCredential"] = chain
		}
		if answer, err = identityRule(request); err != nil {
			return nil, &CallNotSent{Why: err.Error()}
		}
		if why, ok := answer["refusal"]; ok {
			return nil, &CallNotSent{Why: textOf(why)}
		}
		if string(answer["list"]) != "true" || listed {
			break
		}
		if err := session.readListing(ctx, tool); err != nil {
			return nil, err
		}
	}

	var sign map[string]json.RawMessage
	var rounds struct {
		Most               int    `json:"most"`
		MostWithoutAnswers int    `json:"mostWithoutAnswers"`
		TooMany            string `json:"tooMany"`
		NotSent            string `json:"notSent"`
	}
	if json.Unmarshal(answer["sign"], &sign) != nil || json.Unmarshal(answer["rounds"], &rounds) != nil {
		return nil, notSent("the core gave an answer that cannot be read")
	}
	postQuantum := proofsFor(answer, opts.PostQuantum)
	var responses json.RawMessage
	state := ""
	withoutAnswers := 0
	for round := 1; ; round++ {
		if round > 1 && len(responses) == 0 {
			withoutAnswers++
		}
		if round > rounds.Most || withoutAnswers > rounds.MostWithoutAnswers {
			return nil, &CallNotSent{Why: rounds.TooMany}
		}
		start := tool + " was not sent"
		if round > 1 {
			start = rounds.NotSent
		}
		credential, err := a.signRequest(sign, chain, postQuantum)
		if err != nil {
			return nil, &CallNotSent{Why: fmt.Sprintf("%s: it cannot be signed%s (%v)", start, under, err)}
		}
		meta, err := core.Marshal(map[string]any{"com.vouch-protocol/credential": credential})
		if err != nil {
			return nil, err
		}
		result, err := session.CallTool(ctx, ToolRequest{
			Name: tool, Arguments: append(json.RawMessage(nil), answer["arguments"]...), Meta: meta,
			InputResponses: responses, RequestState: state,
		})
		if err != nil || session.AnswerInput == nil {
			return result, err
		}
		var said struct {
			ResultType    string                     `json:"resultType"`
			InputRequests map[string]json.RawMessage `json:"inputRequests"`
			RequestState  string                     `json:"requestState"`
		}
		if json.Unmarshal(result, &said) != nil || said.ResultType != "input_required" {
			return result, nil
		}
		responses = nil
		if len(said.InputRequests) > 0 {
			asked, err := core.Marshal(said.InputRequests)
			if err != nil {
				return nil, err
			}
			answered, err := session.AnswerInput(ctx, asked)
			if err != nil {
				return nil, err
			}
			if string(answered) != "{}" {
				responses = answered
			}
		}
		state = said.RequestState
	}
}

// readListing gives every page of the server's tools/list to the core.
func (s *McpSession) readListing(ctx context.Context, tool string) error {
	listing, cursor := "", ""
	for {
		raw, err := s.ListTools(ctx, cursor)
		if err != nil {
			return err
		}
		var page struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor any               `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return &CallNotSent{Why: tool + " was not sent: the tool list cannot be read"}
		}
		next, _ := page.NextCursor.(string)
		if page.Tools == nil {
			page.Tools = []json.RawMessage{}
		}
		request := map[string]any{"fn": "readListing", "tools": page.Tools, "last": next == "", "tool": tool}
		if s.seen != "" {
			request["seen"] = s.seen
		}
		if listing != "" {
			request["listing"] = listing
		}
		answer, err := identityRule(request)
		if err != nil {
			return &CallNotSent{Why: tool + " was not sent: " + err.Error()}
		}
		if why, ok := answer["refusal"]; ok {
			return &CallNotSent{Why: textOf(why)}
		}
		if next == "" {
			s.seen = textOf(answer["seen"])
			return nil
		}
		listing, cursor = textOf(answer["listing"]), next
	}
}
