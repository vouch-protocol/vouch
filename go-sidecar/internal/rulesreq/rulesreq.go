// Package rulesreq runs one media, transport or tool rule of the core: your
// members, the rule's name, and "now" when the rule reads the time and you
// gave none.
package rulesreq

import (
	"errors"
	"maps"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// Members is a rule's request members, or its answer, as a JSON object. The
// names are the same in every Vouch Protocol SDK.
type Members = map[string]any

// Request is the request for rule fn. defaults are members you may leave out.
func Request(fn string, members Members, needsNow bool, defaults Members) Members {
	request := Members{}
	maps.Copy(request, defaults)
	maps.Copy(request, members)
	request["fn"] = fn
	if _, given := request["now"]; needsNow && !given {
		request["now"] = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	}
	return request
}

// Answer reads the core's JSON answer.
func Answer(raw []byte, err error) (Members, error) {
	if err != nil {
		var refusal *core.Error
		if errors.As(err, &refusal) {
			return nil, &core.Error{Msg: refusal.Msg}
		}
		return nil, err
	}
	var out Members
	if err := core.Into(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Run runs a request through one of the core's rule entries.
func Run(entry func(any) ([]byte, error), request Members) (Members, error) {
	return Answer(entry(request))
}
