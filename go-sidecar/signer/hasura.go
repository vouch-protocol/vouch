// The Hasura auth webhook: the call Hasura GraphQL Engine makes to ask who is
// calling. The Python reference is vouch.guard.hasura.

package signer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// HasuraAction is the action every credential for the webhook names.
const HasuraAction = "hasura.request"

// HasuraCredentialHeader is the header that carries the credential, unless the
// options name another.
const HasuraCredentialHeader = "Vouch-Credential"

// RoleFor is a signer and the Hasura role it gets.
type RoleFor struct {
	// Name is a DID, a domain, or the start of a DID, as the list it is in says.
	Name, Role string
}

// RoleMapping says which verified issuer gets which Hasura role. The owner of
// the server writes it. A credential's reputationScore is the issuer's own
// claim, so it never picks a role.
type RoleMapping struct {
	// DIDRoles is an exact DID to a role.
	DIDRoles map[string]string
	// OrgRoles is an organisation DID (a bare domain means its did:web) and its
	// role. Exact DIDs only, never a subdomain or a path. The first that fits
	// counts.
	OrgRoles []RoleFor
	// OrgPrefixRoles is the start of a DID, up to a whole part (a missing
	// trailing ":" is added), and its role. The first that fits counts.
	OrgPrefixRoles []RoleFor
	// DefaultRole is the role otherwise. "" is "agent_minimal".
	DefaultRole string
	// DelegatedRole is the role of an issuer acting under a grant, checked
	// before the organisation roles, so one of those never widens it. "" is
	// "agent_delegated".
	DelegatedRole string
}

// Role is the role of an issuer. delegated says it acts under a grant.
func (m RoleMapping) Role(issuer string, delegated bool) string {
	if role, there := m.DIDRoles[issuer]; there {
		return role
	}
	if delegated {
		if m.DelegatedRole != "" {
			return m.DelegatedRole
		}
		return "agent_delegated"
	}
	for _, org := range m.OrgRoles {
		if did, err := NormalizeTrustedRoot(org.Name); err == nil && did == issuer {
			return org.Role
		}
	}
	for _, prefix := range m.OrgPrefixRoles {
		start := prefix.Name
		if !strings.HasSuffix(start, ":") {
			start += ":"
		}
		if strings.HasPrefix(start, "did:") && strings.HasPrefix(issuer, start) {
			return prefix.Role
		}
	}
	if m.DefaultRole != "" {
		return m.DefaultRole
	}
	return "agent_minimal"
}

// SessionVariables are the session variables for a verified credential. The
// issuer's reputationScore is not one: nothing checks it, so no permission rule
// should read it. X-Hasura-Vouch-Intent is a digest of the intent, taken from
// the credential as it was given to the passport.
func (m RoleMapping) SessionVariables(passport *CredentialPassport) map[string]string {
	out := map[string]string{
		"X-Hasura-Role":    m.Role(passport.Issuer, len(passport.DelegationChain) > 0),
		"X-Hasura-User-Id": passport.Issuer,
	}
	if chain := passport.DelegationChain; len(chain) > 0 {
		out["X-Hasura-Vouch-Delegation-Depth"] = strconv.Itoa(len(chain))
		out["X-Hasura-Vouch-Root-Issuer"] = chain[0].Issuer
	}
	// A row rule on X-Hasura-User-Id can ask for a caller whose keys this
	// server knows itself: this variable is then absent.
	if passport.KeyNamedBy != "" {
		out["X-Hasura-Vouch-Key-Named-By"] = passport.KeyNamedBy
	}
	if len(passport.Intent) > 0 {
		var text strings.Builder
		pythonDumps(&text, passport.Intent)
		sum := sha256.Sum256([]byte(text.String()))
		out["X-Hasura-Vouch-Intent"] = hex.EncodeToString(sum[:])[:16]
	}
	return out
}

// HasuraOptions configures NewHasuraWebhook.
type HasuraOptions struct {
	// Resource is the GraphQL endpoint URL the agents sign for. Required.
	Resource string
	Roles    RoleMapping
	// Header carries the credential. "" is HasuraCredentialHeader.
	Header string
}

// HasuraWebhook is the Hasura auth webhook over one Guard. It is an
// http.Handler that answers GET /auth (200 with the session variables, or 401
// with the reason) and GET /health. To refuse a revoked DID anywhere in the
// chain, give the guard WithGuardRevocationRegistry.
type HasuraWebhook struct {
	guard *Guard
	opts  HasuraOptions
}

// NewHasuraWebhook builds the webhook. The policy must say what callers sign
// for (its target).
func NewHasuraWebhook(guard *Guard, opts HasuraOptions) (*HasuraWebhook, error) {
	if guard == nil {
		return nil, errors.New("vouch: NewHasuraWebhook takes a guard")
	}
	if guard.policy.Target == "" {
		return nil, errors.New(`vouch: the policy does not say what callers sign for: add "target": "billing-api" ` +
			"(the name of your service) to it")
	}
	if opts.Resource == "" {
		return nil, errors.New("vouch: a Hasura webhook needs Resource: the GraphQL endpoint URL agents sign for")
	}
	if opts.Header == "" {
		opts.Header = HasuraCredentialHeader
	}
	return &HasuraWebhook{guard: guard, opts: opts}, nil
}

// Authenticate decides one request from its headers. When the call is allowed
// it returns true and the session variables, else false and {"error": reason}.
// Every line of the credential's header counts: two are joined, and two
// credentials joined are no credential.
func (h *HasuraWebhook) Authenticate(headers http.Header) (bool, map[string]string) {
	names := make([]string, 0, 1)
	for name := range headers {
		if strings.EqualFold(name, h.opts.Header) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var lines []string
	for _, name := range names {
		lines = append(lines, headers[name]...)
	}
	var credential any
	if len(lines) > 0 {
		credential = strings.Join(lines, ", ")
	}
	// A role for one DID is for that agent alone.
	named := make([]string, 0, len(h.opts.Roles.DIDRoles))
	for did := range h.opts.Roles.DIDRoles {
		named = append(named, did)
	}
	decision := h.guard.Check(credential, GuardCall{
		Action: HasuraAction, Resource: h.opts.Resource, Transport: "hasura", logResource: h.opts.Resource,
		CallersByName: named,
	})
	if !decision.Allowed {
		return false, map[string]string{"error": decision.Reason}
	}
	passport := *decision.Passport
	// The digest tells 5 from 5.0, so the intent is read with its numbers as
	// they were written.
	if intent := intentAsWritten(lines); intent != nil {
		passport.Intent = intent
	}
	return true, h.opts.Roles.SessionVariables(&passport)
}

// intentAsWritten is the intent of the credential in lines, each number as it
// was written, or nil. The guard has verified that credential.
func intentAsWritten(lines []string) map[string]any {
	decoder := json.NewDecoder(strings.NewReader(strings.Join(lines, ", ")))
	decoder.UseNumber()
	var credential map[string]any
	if decoder.Decode(&credential) != nil {
		return nil
	}
	subject, _ := credential["credentialSubject"].(map[string]any)
	intent, _ := subject["intent"].(map[string]any)
	return intent
}

// ServeHTTP answers GET /auth and GET /health.
func (h *HasuraWebhook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	health := strings.HasSuffix(r.URL.Path, "/health")
	if !health && !strings.HasSuffix(r.URL.Path, "/auth") {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	status, body := http.StatusOK, map[string]string{"status": "ok", "service": "vouch-hasura-webhook"}
	if !health {
		ok, result := h.Authenticate(r.Header)
		body = result
		if !ok {
			status = http.StatusUnauthorized
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// -- json.dumps ------------------------------------------------------------------

// pythonDumps writes value as Python's json.dumps(value, sort_keys=True) does.
func pythonDumps(out *strings.Builder, value any) {
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		out.WriteString(strconv.FormatBool(v))
	case string:
		pythonString(out, v)
	case json.Number:
		out.WriteString(pythonNumber(v))
	case float64:
		// Read with encoding/json: a whole number has lost its ".0", and most
		// were written without one.
		if v == math.Trunc(v) && math.Abs(v) <= guardMaxSafeAmount {
			out.WriteString(strconv.FormatInt(int64(v), 10))
		} else {
			out.WriteString(pythonFloat(v))
		}
	case []any:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteString(", ")
			}
			pythonDumps(out, item)
		}
		out.WriteByte(']')
	case map[string]any:
		names := make([]string, 0, len(v))
		for name := range v {
			names = append(names, name)
		}
		slices.Sort(names) // UTF-8 order is code point order, as Python sorts
		out.WriteByte('{')
		for i, name := range names {
			if i > 0 {
				out.WriteString(", ")
			}
			pythonString(out, name)
			out.WriteString(": ")
			pythonDumps(out, v[name])
		}
		out.WriteByte('}')
	default:
		text, _ := json.Marshal(v)
		out.Write(text)
	}
}

func pythonString(out *strings.Builder, text string) {
	out.WriteByte('"')
	for _, r := range text {
		switch {
		case r == '"' || r == '\\':
			out.WriteByte('\\')
			out.WriteRune(r)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == '\t':
			out.WriteString(`\t`)
		case r == '\b':
			out.WriteString(`\b`)
		case r == '\f':
			out.WriteString(`\f`)
		case r >= 0x20 && r < 0x7f:
			out.WriteRune(r)
		default:
			units := []uint16{uint16(r)}
			if r > 0xffff {
				high, low := utf16.EncodeRune(r)
				units = []uint16{uint16(high), uint16(low)}
			}
			for _, unit := range units {
				out.WriteString(`\u`)
				const digits = "0123456789abcdef"
				out.Write([]byte{digits[unit>>12], digits[unit>>8&15], digits[unit>>4&15], digits[unit&15]})
			}
		}
	}
	out.WriteByte('"')
}

// pythonNumber is a JSON number as Python writes it after reading it: a whole
// number with its digits, any other as a float.
func pythonNumber(n json.Number) string {
	text := string(n)
	if !strings.ContainsAny(text, ".eE") {
		if text == "-0" {
			return "0"
		}
		return text
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return text
	}
	return pythonFloat(f)
}

// pythonFloat is repr() of a float.
func pythonFloat(f float64) string {
	scientific := strconv.FormatFloat(f, 'e', -1, 64)
	_, power, _ := strings.Cut(scientific, "e")
	exponent, _ := strconv.Atoi(power)
	if exponent < -4 || exponent >= 16 {
		return scientific
	}
	text := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(text, ".") {
		text += ".0"
	}
	return text
}
