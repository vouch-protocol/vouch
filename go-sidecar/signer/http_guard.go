package signer

// Check an HTTP request a server received before its handler runs. The request
// is read by the Rust core (vouch_guard_rules "httpCall"), the same way in every
// language, and then decided by Guard.Check.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"math"
	"net/http"
	"regexp"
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
	// "reports/{name}" (filled from r.PathValue). Empty binds the method, the
	// URL and, for a method that carries one, the body.
	Resource string
	// UnboundBody leaves the body out of the default resource.
	UnboundBody bool
	// Amount is what the request spends: a path value, a member of the JSON
	// body, a query parameter, or "query:name".
	Amount string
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
func (h *HTTPGuard) Protect(next http.Handler, route HTTPRoute) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := h.Check(r, route)
		if !d.Allowed {
			w.Header().Set("Content-Type", d.ContentType)
			w.WriteHeader(d.Status)
			_, _ = io.WriteString(w, d.Body)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), httpPassportKey{}, d.Passport)))
	})
}

var httpTemplateField = regexp.MustCompile(`\{([^{}]*)\}`)

// Check decides whether the handler may run for r. It may read r.Body, and
// puts it back.
func (h *HTTPGuard) Check(r *http.Request, route HTTPRoute) HTTPDecision {
	g := h.guard
	asked, body, err := h.ask(r, route)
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
	return h.answer(g.Check(credential, call), route.Action, body)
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
	Decision   struct{ Reason, Detail string }
	Call       struct {
		Resource      string
		ResourceError string
		LivePass      any
		LogResource   string
		Amount        any
	}
}

// ask has the core read the request, reading the body when it says to.
func (h *HTTPGuard) ask(r *http.Request, route HTTPRoute) (httpAsked, []byte, error) {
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
	params := map[string]string{}
	names := []string{strings.TrimPrefix(route.Amount, "query:")}
	for _, m := range httpTemplateField.FindAllStringSubmatch(route.Resource, -1) {
		names = append(names, m[1])
	}
	for _, name := range names {
		if v := r.PathValue(name); name != "" && v != "" {
			params[name] = v
		}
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
				"resource":       orNil(route.Resource),
				"params":         params,
				"bindBody":       !route.UnboundBody,
				"amount":         orNil(route.Amount),
				"header":         orNil(route.Header),
				"livePassHeader": orNil(route.LivePassHeader),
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
				sent = "gone"
			case int64(len(read)) > limit:
				sent = "tooLarge"
			default:
				sent = map[string]string{"b64": base64.StdEncoding.EncodeToString(read)}
			}
		}
	}
	return asked, read, io.ErrNoProgress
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
