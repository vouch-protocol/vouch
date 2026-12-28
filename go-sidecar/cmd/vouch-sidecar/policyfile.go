package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/paths"
	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// makeOne is the command that writes the sidecar's policy, which says what it
// may sign (a server's policy, with --root, says who may call).
func makeOne(file string) string {
	if file != "" {
		file = policy.ShellQuote(file) + " "
	}
	return "pip install vouch-protocol, then vouch policy init " + file +
		"--signer --action ACTION (what it may sign for, such as send_email)"
}

// ownPolicyNote says how to use the user's own policy ($VOUCH_DIR/policy.json,
// the one the MCP signer reads when nothing names another) when there is one:
// the sidecar never reads it by itself. "" when there is none.
func ownPolicyNote(getenv func(string) string) string {
	own := policy.CLIPolicyPath(getenv)
	if info, err := os.Stat(own); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return ". Your own policy, " + own + ", is the one the MCP signer reads, and the sidecar " +
		"reads it only when named. To use it here: --policy " + policy.ShellQuote(own)
}

// policyFoundBy says how the policy file was found, for the line the sidecar
// logs at start.
func policyFoundBy(path string, getenv func(string) string) string {
	switch {
	case path != "":
		return "named by --policy"
	case strings.TrimSpace(getenv("VOUCH_POLICY")) != "":
		return "named by VOUCH_POLICY"
	default:
		return "found in the folder the sidecar started in"
	}
}

// sidecarSettings is what the policy file sets for the sidecar.
type sidecarSettings struct {
	policy         *policy.Policy
	defaultSeconds int
	maxSeconds     int
	hybrid         bool
	consent        string
	origins        originList
	hosts          map[string]bool
}

// loadSidecarPolicy reads the policy file (--policy, else VOUCH_POLICY, else
// ./vouch-policy.json). The sidecar does not start without one: its rules say
// what the sidecar signs, its signing section sets the validity window, the
// post-quantum proof and consent, and its network section the browser origins
// and the Host names the sidecar answers to.
//
// No file is one line that names VOUCH_POLICY and `vouch policy init`. A file
// that is named or found but does not load stops the sidecar with every
// problem listed, one per line (see the policy package), in the same words as
// the Python and TypeScript loaders.
func loadSidecarPolicy(path string) (sidecarSettings, error) {
	file := policy.Find(path, os.Getenv)
	if file == "" {
		return sidecarSettings{}, errors.New(policy.NoPolicyPlaces + ". To write one: " + makeOne("") + ownPolicyNote(os.Getenv))
	}
	if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
		return sidecarSettings{}, errors.New(file + ": there is no such file. To make it: " + makeOne(file))
	}
	p, err := policy.Load(file)
	if err != nil {
		return sidecarSettings{}, err
	}
	out := sidecarSettings{
		policy:         p,
		defaultSeconds: int(p.Signing.DefaultValidity),
		maxSeconds:     int(p.Signing.MaxValidity),
		hybrid:         p.Signing.Hybrid,
		consent:        p.Signing.Consent,
	}
	for _, origin := range p.Network.AllowedOrigins {
		if err := out.origins.Set(origin); err != nil {
			return sidecarSettings{}, fmt.Errorf("%s: /network/allowedOrigins: %w", p.Source, err)
		}
	}
	if len(p.Network.AllowedHosts) > 0 {
		out.hosts = make(map[string]bool, len(p.Network.AllowedHosts))
		for _, host := range p.Network.AllowedHosts {
			out.hosts[strings.ToLower(host)] = true
		}
	}
	return out, nil
}

// revokedRefusal is why the operator's own revoked list ("vouch revoke") stops
// this signature, or "": the sidecar's DID is on it, or the grant it would sign
// under, or whoever it would hand its authority to.
func revokedRefusal(p *policy.Policy, did string, parent, delegatee any) string {
	about := []map[string]any{{"issuer": did}}
	switch given := parent.(type) {
	case map[string]any:
		about = append(about, given)
	case []any:
		for _, grant := range given {
			if g, ok := grant.(map[string]any); ok {
				about = append(about, g)
			}
		}
	}
	if to, ok := delegatee.(string); ok {
		about = append(about, map[string]any{"issuer": to})
	}
	return p.RevokedList().Refuses(about...)
}

// policyRefusal is why the policy does not let this sidecar sign the intent,
// or "" when it does: the rules must allow the sidecar's own DID the action on
// the target and the resource (see policy.SignerRules for the "*" rules),
// unless signing.allowAnyAction is set, when only the except lists are asked;
// with checks.requireResource a resource of "unspecified" is refused.
// underGrant says the request carries a grant to sign under, which grantRefusal
// then checks. chain is the DIDs that grant names (grantChainDIDs): the except
// lists of their blocks hold too.
func policyRefusal(p *policy.Policy, did, action, target, resource string, underGrant bool, chain ...string) string {
	if p == nil {
		return ""
	}
	if p.RequireResource && resource == "unspecified" {
		return "the policy requires a resource (checks.requireResource)"
	}
	fence, notPlain := p.Rules.FenceHitChain(did, chain, action, target, resource, false)
	if p.Signing.AllowAnyAction {
		// Any action, and still nothing an except leaves out.
		if fence == "" {
			return ""
		}
		return "the policy does not allow this sidecar to sign that (" + policy.ReasonResourceOutsideScope + "). " +
			advice(p, did, action, target, resource, false, fence, notPlain)
	}
	if d := p.SignerRules(did, underGrant).CheckChain(did, chain, action, target, resource); !d.Allow {
		why := "the policy does not allow this sidecar to sign that (" + d.Reason + ")"
		if fence != "" {
			// What the except says comes first: no other change can allow it.
			return why + ". " + advice(p, did, action, target, resource, false, fence, notPlain)
		}
		if !underGrant && p.SignerRules(did, true).CheckChain(did, chain, action, target, resource).Allow {
			why += `: its "*" rule is for callers with a grant from trust.roots. Send the grant as parentCredential`
		} else if p.Rules.CheckChain(did, chain, action, target, resource).Allow {
			why += `: its "*" rule is for the callers in trust, and this sidecar is not one. ` +
				advice(p, did, action, target, resource, false, fence, notPlain)
		} else if d.Reason != policy.ReasonInvalidResource {
			why += ". " + advice(p, did, action, target, resource, false, fence, notPlain)
		} else if policy.LooksLikeURL(resource) {
			why += ". " + urlForm
		}
		return why
	}
	return ""
}

// advice is what the owner does to allow the call: fenceWords when an except
// in the policy refuses it (fence, notPlain from policy.RuleSet.FenceHitChain),
// as no rule added can open it, else allowIt. Every refusal that tells the
// owner what to do asks here. The sidecar's caller is the owner's own
// software, so the words name the entry, as vouch connect does.
func advice(p *policy.Policy, did, action, target, resource string, subtree bool, fence string, notPlain bool) string {
	if fence != "" {
		return fenceWords(fence, notPlain)
	}
	return allowIt(p, did, action, target, resource, subtree)
}

// fenceWords says what is true when an except in the policy refuses the call:
// no rule added can open it, so it names the entry and what the owner can do,
// and, when the resource is not in a strict form, which forms are
// (policy.StrictForm). Same words as the Python signer's.
func fenceWords(fence string, notPlain bool) string {
	if notPlain {
		return "The except in rule " + fence + " needs a resource in a strict form, and this one is not: " +
			policy.StrictForm + ". So this tool needs a resource of its own"
	}
	return "An except in rule " + fence + " leaves this resource out. To allow it, the owner narrows that except"
}

// plainWord is text that can stand in a command a person is asked to run. It
// has no &, which ends a command in the Windows prompt, quoted or not.
var plainWord = regexp.MustCompile(`^[\w.:/@%+=,~#?][\w.:/@%+=,~#?-]*$`)

// schemeAlone is an address that every web address is under, such as https://.
var schemeAlone = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:/*$`)

// urlForm is why a web address that a rule cannot name is refused.
const urlForm = `A URL is read only as scheme://host/path?query, so ask for it that way: a host name or ` +
	`[IPv6] address with an optional :port, a path with no //, no . or .. part, no backslash ` +
	`and no encoded /, \, ? or #, and no space at its end. Only schemes other than http, ` +
	`https, ws, wss, ftp and file may have a user name before the host or an empty host`

// urlFolder is the rule for a web address with a query, without its query,
// and everything under it, such as "GET https://api.example/items/**" for
// "GET https://api.example/items?page=2".
func urlFolder(resource string) string {
	start, host, _, parts, _ := policy.URLParts(resource)
	var folder strings.Builder
	folder.WriteString(start + host)
	for _, part := range parts {
		if part != "" {
			folder.WriteString("/")
			folder.WriteString(part)
		}
	}
	folder.WriteString("/**")
	return folder.String()
}

// allowIt is what the owner does to allow this: a command to run when the
// words can stand in one, else the rule to add.
//
// The words are the caller's, so the text says what the command allows, and the
// command names all of them: one that left the target out would allow far more
// than was asked for. Only a call's arguments, as JSON, are left out: a rule
// for them would allow that one call again. A rule reads * as "any", so a
// request that holds one gets no command. subtree says the request is for a
// grant, which covers everything under the resource too.
func allowIt(p *policy.Policy, did, action, target, resource string, subtree bool) string {
	arguments := strings.HasPrefix(resource, "{") && json.Valid([]byte(resource))
	words := []string{action, target}
	if !arguments {
		words = append(words, resource)
	}
	if strings.Contains(strings.Join(words, ""), "*") {
		return `The request holds a *, which a rule reads as "any". The owner decides what to allow and writes that rule`
	}
	if !arguments && schemeAlone.MatchString(resource) {
		return "Every such address is under that resource. The owner decides what to allow and writes that rule"
	}
	_, err := policy.NormalizePattern(resource)
	if _, ok := policy.NormalizeResource(resource); (err != nil || !ok) && !arguments {
		if policy.LooksLikeURL(resource) {
			return urlForm
		}
		return "No rule can name that resource, so ask for it by its plain path"
	}
	if one, ok := policy.NormalizeResource(resource); ok && !arguments && policy.IsURL(resource) {
		// Shown in its one form, the form a rule reads it in.
		resource = one
		words[2] = one
	}
	source := paths.AsFound(p.Source)
	short, plain := true, !strings.Contains(action, ",")
	for _, word := range words {
		short = short && len(word) <= 200
		plain = plain && plainWord.MatchString(word)
	}
	if !short {
		return "To allow it, the owner adds a rule for " + did + " to " + source
	}
	covers, under, named := "for that resource and everything under it", strings.TrimRight(resource, "/")+"/**", resource
	lead, anyTail := "To allow it", ""
	if tail := policy.URLTail(resource); !arguments && tail != "" {
		// A web address's query or fragment is matched apart from its path,
		// with nothing under it. What a grant covers under it, only a rule for
		// the address without its query and everything under it can, so the
		// advice first asks for the address without its query. Otherwise it
		// also says how to allow any query.
		covers, under = "for that resource", resource
		if subtree {
			named = urlFolder(resource)
			covers, under = "for the address without its query and everything under it", named
			lead = "Ask for the grant on " + resource[:len(resource)-len(tail)] + ", without its query: a rule for " +
				"that address and everything under it can allow that. Or, to allow this one"
		} else {
			word := "fragment"
			if tail[0] == '?' {
				word = "query"
			}
			anyTail = ". To allow any " + word + " there, write " + resource[:len(resource)-len(tail)] + tail[:1] + "** instead"
		}
	}
	if arguments {
		covers, under = "for any arguments or resource", "**"
	}
	if !plain {
		return lead + ", " + covers + ", the owner adds this rule to " + source + " and starts the sidecar again: " +
			`{"did":` + asciiJSON(did) + `,"allow":[{"action":` + asciiJSON(action) + `,"target":` + asciiJSON(target) +
			`,"resource":` + asciiJSON(under) + `}]}` + anyTail
	}
	const runs = "the owner runs this and starts the sidecar again"
	command := "vouch policy init " + policy.ShellQuote(source) + " --signer --did " + policy.ShellQuote(did) +
		" --action " + policy.ShellQuote(action) + " --target " + policy.ShellQuote(target)
	if arguments {
		return "To allow " + action + " on " + target + " " + covers + ", " + runs + ": " + command
	}
	return lead + ", " + covers + ", " + runs +
		" (leave out --resource to allow every resource): " + command + " --resource " + policy.ShellQuote(named) + anyTail
}

// asciiJSON is text as a JSON string that shows every character as it is, also
// one that would change the order of the line it stands in.
func asciiJSON(text string) string {
	quoted, _ := json.Marshal(text) // a string always has a JSON form
	var out strings.Builder
	for _, unit := range utf16.Encode([]rune(string(quoted))) {
		if unit > 126 {
			fmt.Fprintf(&out, `\u%04x`, unit)
		} else {
			out.WriteByte(byte(unit))
		}
	}
	return out.String()
}

// handOnRefusal is why the policy does not let this sidecar hand on authority
// over the resource, or "". A grant for "reports" covers everything under it
// too, so the rules must as well, and no except may reach into it. chain is
// the DIDs of the grant it signs under (grantChainDIDs).
func handOnRefusal(p *policy.Policy, did, action, target, resource string, underGrant bool, chain ...string) string {
	if p == nil {
		return ""
	}
	fence, notPlain := p.Rules.FenceHitChain(did, chain, action, target, resource, true)
	refused := "a grant for " + clip(resource) + " covers everything under it too, and the policy does not allow this sidecar that"
	if p.Signing.AllowAnyAction {
		if fence == "" {
			return ""
		}
		return refused + ". " + advice(p, did, action, target, resource, true, fence, notPlain)
	}
	if p.SignerRules(did, underGrant).CoversEverythingUnderChain(did, chain, action, target, resource) {
		return ""
	}
	return refused + ". " + advice(p, did, action, target, resource, true, fence, notPlain)
}

// grantRefusal is why the grant a request carries does not let this sidecar
// sign by a "*" rule, or "": every signature in it must check out here, and it
// must start at one of trust.roots. A rule that names the sidecar needs no
// grant. handsOn says the sidecar would issue a grant itself, which needs the
// rule to cover everything under the resource.
func grantRefusal(p *policy.Policy, did string, parent any, keys signer.GrantKeys, action, target, resource string, handsOn bool) string {
	if p == nil || p.Signing.AllowAnyAction {
		return ""
	}
	chain := grantChainDIDs(parent)
	own := p.SignerRules(did, false)
	if own.CheckChain(did, chain, action, target, resource).Allow &&
		(!handsOn || own.CoversEverythingUnderChain(did, chain, action, target, resource)) {
		return ""
	}
	check, err := signer.CheckParentGrants(parent, keys)
	if err != nil {
		return err.Error()
	}
	if check.Refusal != "" {
		return check.Refusal
	}
	for _, unchecked := range check.Unchecked {
		if unchecked.What == "signature" {
			return "the signature of the grant from " + unchecked.DID + " cannot be checked here. Add that key to " +
				"trust.keys in the policy"
		}
	}
	grants, err := signer.ParentGrants(parent)
	if err != nil {
		return err.Error()
	}
	// The first grant is where authority starts. One that says it was itself
	// made under another is not a start, whatever it claims.
	if len(grants) > 0 {
		first := grants[0]
		start, _ := first["issuer"].(string)
		if object, isObject := first["issuer"].(map[string]any); isObject {
			start, _ = object["id"].(string)
		}
		subject, _ := first["credentialSubject"].(map[string]any)
		for _, root := range p.Roots {
			chain, isList := subject["delegationChain"].([]any)
			if root == start && (subject["delegationChain"] == nil || (isList && len(chain) == 0)) {
				return ""
			}
		}
	}
	return "the grant does not start at one of the policy's trust.roots"
}

// grantChainDIDs is the DIDs a grant or grant chain names, root first: each
// grant's issuer and the delegatee it names. A parent that is not a grant
// names none; signing under it is refused later (signer.DelegationLinksWith).
func grantChainDIDs(parent any) []string {
	if parent == nil {
		return nil
	}
	grants, err := signer.ParentGrants(parent)
	if err != nil {
		return nil
	}
	var dids []string
	for _, grant := range grants {
		issuer, _ := grant["issuer"].(string)
		if object, isObject := grant["issuer"].(map[string]any); isObject {
			issuer, _ = object["id"].(string)
		}
		subject, _ := grant["credentialSubject"].(map[string]any)
		intent, _ := subject["intent"].(map[string]any)
		delegatee, _ := intent["delegatee"].(string)
		for _, did := range []string{issuer, delegatee} {
			if did != "" {
				dids = append(dids, did)
			}
		}
	}
	return dids
}
