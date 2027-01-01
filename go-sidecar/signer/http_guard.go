package signer

// Check an HTTP request a server received before its handler runs. The request
// is read by the Rust core (vouch_guard_rules "httpCall"), the same way in every
// language, and then decided by Guard.Check.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// HTTPRoute is what one route asks for.
type HTTPRoute struct {
	// Action a credential must name.
	Action string
	// Resource is what the route acts on, such as "reports" or
	// "reports/{name}" (filled from r.PathValue). A field is a name alone:
	// "{path}" for the mux pattern "{path...}". Empty binds the method, the URL
	// and, for a method that carries one, the body.
	Resource string
	// UnboundBody leaves the body out of the default resource.
	UnboundBody bool
	// Amount is what the request spends. "total" is r.PathValue("total"), or
	// else a member of the JSON body, or a query parameter on a GET. To say the
	// place yourself, write "path:total", "body:total" or "query:total". For the
	// query, the handler reads r.URL.Query().Get("total"), and not
	// r.FormValue, which takes a form's total before the query's. Behind a router
	// that does not set path values, call r.SetPathValue("total", ...) with the
	// router's own value.
	Amount string
	// BodyHasNoAmount says that the handler never takes the amount from the
	// body. Set it on a route with its amount in the URL that takes a body the
	// guard cannot look into, such as an upload. Such a body is refused
	// otherwise. A plain name is then a path value only. With "body:total" it
	// changes nothing.
	BodyHasNoAmount bool
	// BodyCredential takes a credential from the JSON body on a route with
	// Resource or UnboundBody too, as any other route does. The guard then
	// reads every body to its end, and refuses one that is not plain JSON or
	// is over the limit, a body sent with a GET, and a request that uses both
	// places. Without it the guard does not look in the body there. New in 5.1.0.
	BodyCredential bool
	// Header carries the credential. Empty is "Vouch-Credential".
	Header string
	// LivePassHeader carries a LivePass. Empty is "Vouch-Live-Pass".
	LivePassHeader string
}

// HTTPDecision is the answer on one request.
type HTTPDecision struct {
	GuardDecision
	// Status to answer with: 200 when allowed, else 401, 403, 413 or 503.
	Status int
	// ContentType and Body are the refusal to send back. Both empty when
	// allowed.
	ContentType string
	Body        string
	// RequestBody is the body that was checked, when the guard read one.
	RequestBody []byte
	// LookedInBody says whether the guard looked for a credential in the body.
	// When it is false, nobody checked a "vouchProtocol" member there, so do
	// not use one. New in 5.1.0.
	LookedInBody bool
}

// HTTPGuard checks HTTP requests with a Guard.
type HTTPGuard struct {
	guard *Guard
	// Scheme is the client's scheme, "http" or "https", when TLS ends before
	// this server. Empty reads it from the request.
	Scheme string
	// PeerCertificate reads the caller's workload from the request's mTLS
	// client certificate, such as a *spiffe.PeerReader. Nil reads none.
	PeerCertificate interface {
		CallFromRequest(r *http.Request, call GuardCall) GuardCall
	}
}

// NewHTTPGuard makes an HTTPGuard over guard.
func NewHTTPGuard(guard *Guard) *HTTPGuard { return &HTTPGuard{guard: guard} }

type httpPassportKey struct{}

// HTTPPassport is the verified passport of a request that Protect let through,
// or nil.
func HTTPPassport(ctx context.Context) *CredentialPassport {
	p, _ := ctx.Value(httpPassportKey{}).(*CredentialPassport)
	return p
}

// Protect runs next only for a request the guard allows. The handler reads the
// same body bytes that were checked, and finds the passport with HTTPPassport.
//
// Put it on the route's own handler, inside the mux:
// mux.Handle("POST /pay/{total}", h.Protect(pay, route)). Around a whole mux,
// or around middleware that has a mux inside, no path value is there yet when
// the guard looks. There, write "path:total" for an amount in the path: the guard
// then refuses the request instead of looking in the body.
//
// It panics when the route could not work, such as with the Resource
// "files/{path...}", as ServeMux does for a bad pattern.
func (h *HTTPGuard) Protect(next http.Handler, route HTTPRoute) http.Handler {
	if err := route.problem(); err != nil {
		panic("signer: Protect: " + err.Error())
	}
	mux, _ := next.(*http.ServeMux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pattern := r.Pattern
		if mux != nil {
			_, pattern = mux.Handler(r)
		}
		d := h.check(r, route, pattern)
		if !d.Allowed {
			w.Header().Set("Content-Type", d.ContentType)
			w.WriteHeader(d.Status)
			_, _ = io.WriteString(w, d.Body)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), httpPassportKey{}, d.Passport)))
	})
}

// problem says why a route could not work for any request.
func (route HTTPRoute) problem() error {
	if route.Amount == "query:" || route.Amount == "body:" || route.Amount == "path:" {
		return errors.New("Amount takes a name, or path:, body: or query: and a name")
	}
	return checkTemplate(route.Resource)
}

// Check decides whether the handler may run for r. It may read r.Body, and
// puts it back. A route that could not work is refused.
func (h *HTTPGuard) Check(r *http.Request, route HTTPRoute) HTTPDecision {
	return h.check(r, route, r.Pattern)
}

// check is Check for a request that pattern, a ServeMux pattern, matches.
func (h *HTTPGuard) check(r *http.Request, route HTTPRoute, pattern string) HTTPDecision {
	g := h.guard
	asked, body, err := h.ask(r, route, pattern)
	path := r.URL.Path
	if err != nil {
		refused := guardDeny(GuardReasonDidNotVerify, GuardDetailFailed)
		refused.Note = "the request cannot be read"
		return h.answer(g.refuseHTTPEarly(refused, route.Action, r.Method+" "+path), route.Action, body)
	}
	for _, advice := range asked.Advice {
		sayHTTPOnce(advice)
	}
	if asked.Next == "done" {
		refused := guardDeny(asked.Decision.Reason, asked.Decision.Detail)
		return h.answer(g.refuseHTTPEarly(refused, route.Action, r.Method+" "+path), route.Action, body)
	}
	call := GuardCall{
		Action:        route.Action,
		Resource:      asked.Call.Resource,
		LivePass:      asked.Call.LivePass,
		Transport:     "http",
		logResource:   asked.Call.LogResource,
		resourceError: asked.Call.ResourceError,
		SessionProof:  asked.Call.SessionProof,
	}
	if h.PeerCertificate != nil {
		call = h.PeerCertificate.CallFromRequest(r, call)
	}
	if asked.Call.Amount != nil {
		amount := math.NaN() // refused: the request does not say it
		if n, ok := asked.Call.Amount.(json.Number); ok {
			if f, err := n.Float64(); err == nil {
				amount = f
			}
		}
		call.Amount = &amount
	}
	var credential any
	if asked.Credential != nil {
		credential = *asked.Credential
	}
	d := h.answer(g.Check(credential, call), route.Action, body)
	d.LookedInBody = asked.LookedInBody
	return d
}

// refuseHTTPEarly records, logs and traces a refusal made before any check.
func (g *Guard) refuseHTTPEarly(d GuardDecision, action, logResource string) GuardDecision {
	call := GuardCall{Action: action, Transport: "http", logResource: logResource}
	end := startGuardSpan(call)
	d.Help, _ = help.For(d.Reason, d.Detail)
	d.Code, _ = help.CodeFor(d.Reason, d.Detail)
	d = g.recorded(d, auditCall{action: action})
	g.log(d, call)
	end(d)
	return d
}

type httpAsked struct {
	Next       string
	Credential *string
	Advice     []string
	// Whether the core looked for a credential in the body.
	LookedInBody bool
	Decision     struct{ Reason, Detail string }
	Call         struct {
		Resource      string
		ResourceError string
		LivePass      any
		SessionProof  any
		LogResource   string
		Amount        any
	}
}

// ask has the core read the request, reading the body when it says to. The core
// judges the whole path the client asked for (RequestURI), also behind
// http.StripPrefix, and refuses a path that r.URL.Path is not the end of.
func (h *HTTPGuard) ask(r *http.Request, route HTTPRoute, pattern string) (httpAsked, []byte, error) {
	var asked httpAsked
	scheme := h.Scheme
	if scheme == "" {
		scheme = "http"
		if r.TLS != nil {
			scheme = "https"
		}
	}
	target := r.RequestURI
	if target == "" {
		target = r.URL.RequestURI()
	}
	target = escapedTarget(target)
	headers := [][2]string{}
	if r.Host != "" {
		headers = append(headers, [2]string{"Host", r.Host})
	}
	for name, values := range r.Header {
		if strings.EqualFold(name, "Host") {
			continue
		}
		for _, v := range values {
			headers = append(headers, [2]string{name, v})
		}
	}
	for _, encoding := range r.TransferEncoding {
		headers = append(headers, [2]string{"Transfer-Encoding", encoding})
	}
	if r.ContentLength > 0 && r.Header.Get("Content-Length") == "" {
		headers = append(headers, [2]string{"Content-Length", strconv.FormatInt(r.ContentLength, 10)})
	}
	// Each name the pattern has, also one with no value yet: the core refuses an
	// amount that the path names in other letter case.
	params := map[string]string{}
	for _, name := range patternNames(pattern) {
		params[name] = r.PathValue(name)
	}
	for _, name := range fieldNames(route.Resource) {
		if v := r.PathValue(name); v != "" {
			params[name] = v
		} else {
			delete(params, name)
		}
	}
	amount := strings.TrimPrefix(route.Amount, "path:")
	if v := r.PathValue(amount); v != "" {
		params[amount] = v
	}
	limit := h.guard.policy.MaxBytes
	var sent any = "unread"
	var read []byte
	for range 2 {
		request := map[string]any{
			"fn":       "httpCall",
			"maxBytes": limit,
			"action":   route.Action,
			"request": map[string]any{
				"method":    r.Method,
				"scheme":    scheme,
				"target":    target,
				"routePath": r.URL.Path,
				"headers":   headers,
				"server":    nil,
				"body":      sent,
			},
			"route": map[string]any{
				"resource":        orNil(route.Resource),
				"params":          params,
				"bindBody":        !route.UnboundBody,
				"amount":          orNil(route.Amount),
				"bodyHasNoAmount": route.BodyHasNoAmount,
				"bodyCredential":  route.BodyCredential,
				"amountLine":      `Amount: "{}"`,
				"header":          orNil(route.Header),
				"livePassHeader":  orNil(route.LivePassHeader),
			},
		}
		raw, err := core.GuardRules(request)
		if err != nil {
			return asked, read, coreError(err)
		}
		if err := core.IntoNumbers(raw, &asked); err != nil {
			return asked, read, err
		}
		if asked.Next != "body" {
			return asked, read, nil
		}
		sent = "none"
		if r.Body != nil && r.Body != http.NoBody {
			original := r.Body
			read, err = io.ReadAll(io.LimitReader(original, limit+1))
			// The handler reads the same bytes, then whatever is left.
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(read), original), original}
			switch {
			case err != nil:
				sent = "failed"
			case int64(len(read)) > limit:
				sent = "tooLarge"
			default:
				sent = map[string]string{"b64": base64.StdEncoding.EncodeToString(read)}
			}
		}
	}
	return asked, read, io.ErrNoProgress
}

// patternNames gives the names of a ServeMux pattern's path values: "to" and
// "rest" of "POST /pay/{to}/{rest...}".
func patternNames(pattern string) []string {
	var names []string
	for _, piece := range strings.Split(pattern, "{")[1:] {
		name, _, _ := strings.Cut(piece, "}")
		if name = strings.TrimSuffix(name, "..."); name != "$" && name != "" {
			names = append(names, name)
		}
	}
	return names
}

// escapedTarget writes each byte outside ASCII as an escape, as the core
// writes it. A target that is not UTF-8 then stays what it was, and is refused,
// instead of reaching the core as U+FFFD and naming another path.
func escapedTarget(target string) string {
	const hex = "0123456789ABCDEF"
	var out strings.Builder
	for i := 0; i < len(target); i++ {
		if b := target[i]; b < 0x80 {
			out.WriteByte(b)
		} else {
			out.Write([]byte{'%', hex[b>>4], hex[b&0xf]})
		}
	}
	return out.String()
}

func orNil(text string) any {
	if text == "" {
		return nil
	}
	return text
}

func (h *HTTPGuard) answer(d GuardDecision, action string, body []byte) HTTPDecision {
	out := HTTPDecision{GuardDecision: d, Status: http.StatusOK, RequestBody: body}
	if d.Allowed {
		return out
	}
	var answer struct {
		Status      int
		ContentType string
		Body        string
	}
	out.Status, out.ContentType = http.StatusForbidden, "application/json"
	raw, err := core.GuardRules(map[string]any{
		"fn":       "httpAnswer",
		"decision": map[string]any{"reason": d.Reason, "detail": orNil(d.Detail)},
		"action":   action,
	})
	if err == nil && core.Into(raw, &answer) == nil {
		out.Status, out.ContentType, out.Body = answer.Status, answer.ContentType, answer.Body
	}
	return out
}

var httpAdvised sync.Map

// sayHTTPOnce tells the route's owner something once.
func sayHTTPOnce(advice string) {
	if _, said := httpAdvised.LoadOrStore(advice, true); !said {
		log.Printf("Vouch Protocol: %s", advice)
	}
}
