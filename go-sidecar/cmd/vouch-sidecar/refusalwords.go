package main

import (
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// fixedRefusals are the sidecar's refusals that are fixed text: a trace span
// and the "refused" log line may show them. Every other refusal can carry
// words the caller chose (a member name, a resource, an error's text), so
// those show "refused", or only the fixed words they start with.
var fixedRefusals = func() map[string]bool {
	fixed := map[string]bool{}
	for _, text := range []string{
		"not found",
		"method not allowed",
		"a valid bearer token is required",
		"Content-Type must be application/json",
		"the request is too large",
		"the request target must be a path",
		"invalid request: the request has no Host header",
		"invalid request: send the body with a Content-Length header",
		shortBodyText, numberLimitText, tooDeepText,
		notJSONText, notObjectText, repeatText, notUnicodeText,
		payloadFormRefusal, chainNotAccepted, grantNotTaken, grantsNotAllowed,
		noPQWithCloudKey, noSavedPQKey, cloudDidNotSign,
		"the request needs an intent with action, target and resource",
		"sensitive mode signs the payload form only",
		"send the lifetime once, as validSeconds or valid_seconds, not both",
		"send the grant once, as parentCredential or parent_credential, not both",
		signer.ErrInvalidValidSeconds.Error(),
		"reputationScore must be a whole number",
		"credentialStatus must be an object",
		"signature request denied by user",
		"public key unavailable",
		"this sidecar only answers local requests",
		"this sidecar does not answer for that host name (network.allowedHosts)",
		"the policy requires a resource (checks.requireResource)",
	} {
		fixed[text] = true
	}
	for _, name := range []string{"Host", "Content-Type", "Content-Length", "Authorization"} {
		fixed["invalid request: the request repeats the "+name+" header"] = true
	}
	for _, field := range []string{"action", "target", "resource"} {
		fixed["intent."+field+" is required and must be a string"] = true
	}
	return fixed
}()

// fixedRefusalStarts are refusals whose first words are fixed and whose rest
// can name what the caller sent: only the first words are shown.
var fixedRefusalStarts = []string{
	"unknown field in the request",
	"the policy does not allow this sidecar to sign that",
	"signing failed",
	"this identity has no saved post-quantum key",
	"validity must be between",
}

// refusalWords is a refusal as a trace span or the "refused" log line shows
// it: fixed words only, at most 160 characters, else "refused".
func refusalWords(reason string) string {
	if fixedRefusals[reason] {
		// A long one is cut to its first clause; all of it is fixed text.
		text := reason
		for _, stop := range []string{"", " (", "; ", ". "} {
			if stop != "" {
				text, _, _ = strings.Cut(text, stop)
			}
			if shown.OnSpan(text) {
				return text
			}
		}
		return "refused"
	}
	for _, start := range fixedRefusalStarts {
		if strings.HasPrefix(reason, start) {
			return start
		}
	}
	return "refused"
}
