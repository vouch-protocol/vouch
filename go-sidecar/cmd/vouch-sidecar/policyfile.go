package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/policy"
)

// noPolicyHint is added to the loader's "no policy file" line, so the one
// line also says how to make one.
const noPolicyHint = "; `vouch policy init` writes one"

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
// problem listed, one per line (see internal/policy), in the same words as
// the Python and TypeScript loaders.
func loadSidecarPolicy(path string) (sidecarSettings, error) {
	file := policy.Find(path, os.Getenv)
	if file == "" {
		return sidecarSettings{}, errors.New(policy.NoPolicyMessage + noPolicyHint)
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

// policyRefusal is why the policy does not let this sidecar sign the intent,
// or "" when it does: the rules must allow the sidecar's own DID (or "*") the
// action on the target and the resource, unless signing.allowAnyAction is
// set; with checks.requireResource a resource of "unspecified" is refused.
func policyRefusal(p *policy.Policy, did, action, target, resource string) string {
	if p == nil {
		return ""
	}
	if p.RequireResource && resource == "unspecified" {
		return "the policy requires a resource (checks.requireResource)"
	}
	if p.Signing.AllowAnyAction {
		return ""
	}
	if d := p.Rules.Check(did, action, target, resource); !d.Allow {
		return "the policy does not allow this sidecar to sign that (" + d.Reason + ")"
	}
	return ""
}
