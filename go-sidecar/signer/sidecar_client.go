package signer

// Asks the signing sidecar to sign, so the key stays out of this program.
//
// A token goes over https to any host, and over plain http only to a nearby
// sidecar: this machine, a private or link-local address, or a one-word name
// whose looked-up addresses are all filtered to those. No proxy is used and no
// redirect is followed.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// DefaultSidecarURL is where a sidecar listens unless told otherwise.
const DefaultSidecarURL = "http://127.0.0.1:8877"

// SidecarError says the sidecar refused a request, or could not be reached
// (Status 0).
type SidecarError struct {
	Status int
	Reason string
}

func (e *SidecarError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("sidecar answered %d: %s", e.Status, e.Reason)
	}
	return e.Reason
}

// Help is what to do next, or "".
func (e *SidecarError) Help() string {
	text, _ := help.For(e.Reason, "")
	return text
}

// Code is one fixed word when a grant is the reason, or "".
func (e *SidecarError) Code() string {
	code, _ := help.CodeFor(e.Reason, "")
	return code
}

// SidecarClientOptions says where the sidecar is and how to talk to it.
type SidecarClientOptions struct {
	// URL is the sidecar's address. Left out, VOUCH_SIDECAR_URL, else
	// DefaultSidecarURL.
	URL string
	// Token is the bearer token; a pointer to "" sends none. Left out, it is
	// VOUCH_SIDECAR_TOKEN, else the saved ~/.vouch/sidecar-token, which is
	// sent to this machine only.
	Token *string
	// TimeoutSeconds is how long one call may take, from the look-up to the end
	// of the answer (default 10; math.Inf(1) for no limit).
	TimeoutSeconds float64
	// Network is for a network of your own.
	Network Network
}

// SidecarClient talks to one sidecar.
type SidecarClient struct {
	url      string
	token    string
	fromFile bool
	timeout  float64
	network  Network
	problem  error
}

// NewSidecarClient makes a client. A saved token file that others can read is
// an error on the first call.
func NewSidecarClient(options ...SidecarClientOptions) *SidecarClient {
	var opts SidecarClientOptions
	if len(options) > 0 {
		opts = options[0]
	}
	c := &SidecarClient{url: opts.URL, timeout: opts.TimeoutSeconds, network: opts.Network}
	if c.url == "" {
		c.url = os.Getenv("VOUCH_SIDECAR_URL")
	}
	if c.url == "" {
		c.url = DefaultSidecarURL
	}
	c.url = strings.TrimRight(c.url, "/")
	if c.timeout == 0 {
		c.timeout = 10
	}
	if opts.Token != nil {
		c.token = strings.TrimSpace(*opts.Token)
		return c
	}
	if c.token = strings.TrimSpace(os.Getenv("VOUCH_SIDECAR_TOKEN")); c.token != "" {
		return c
	}
	var saved struct {
		Token string `json:"token"`
	}
	if err := identityStore(map[string]any{"fn": "sidecarToken"}, &saved); err != nil {
		c.problem = err
		return c
	}
	c.token, c.fromFile = saved.Token, saved.Token != ""
	return c
}

// SidecarSignOptions is what Sign can also say.
type SidecarSignOptions struct {
	ValidSeconds int
	// ParentChain is the grant, or the chain root first, to act under.
	ParentChain      []map[string]any
	ReputationScore  *int
	CredentialStatus map[string]any
	// PostQuantum asks for post-quantum signatures too (/sign/hybrid). nil,
	// the default, asks for them; Bool(false) asks for the Ed25519 one
	// alone (/sign).
	PostQuantum *bool
}

// Sign asks the sidecar to sign intent. It returns the credential (a
// map[string]any), or the whole grant chain ([]any) when the intent names a
// delegatee.
func (c *SidecarClient) Sign(ctx context.Context, intent map[string]any, options ...SidecarSignOptions) (any, error) {
	var opts SidecarSignOptions
	if len(options) > 0 {
		opts = options[0]
	}
	body := map[string]any{"intent": intent}
	if opts.ValidSeconds != 0 {
		body["validSeconds"] = opts.ValidSeconds
	}
	if len(opts.ParentChain) == 1 {
		body["parentCredential"] = opts.ParentChain[0]
	} else if len(opts.ParentChain) > 1 {
		body["parentCredential"] = opts.ParentChain
	}
	if opts.ReputationScore != nil {
		body["reputationScore"] = *opts.ReputationScore
	}
	if opts.CredentialStatus != nil {
		body["credentialStatus"] = opts.CredentialStatus
	}
	path := "/sign"
	if pqdefault.Resolve(opts.PostQuantum) {
		path = "/sign/hybrid"
	}
	return c.call(ctx, "POST", path, body)
}

// SignContent asks the sidecar to sign a piece of text.
func (c *SidecarClient) SignContent(ctx context.Context, content string) (map[string]any, error) {
	return c.object(ctx, "POST", "/sign/content", map[string]any{"content": content})
}

// Health is readiness, the DID and the last signature time.
func (c *SidecarClient) Health(ctx context.Context) (map[string]any, error) {
	return c.object(ctx, "GET", "/health", nil)
}

// DID is the sidecar's DID and its verification method.
func (c *SidecarClient) DID(ctx context.Context) (map[string]any, error) {
	return c.object(ctx, "GET", "/did", nil)
}

// PublicKeys are the public keys in Multikey form.
func (c *SidecarClient) PublicKeys(ctx context.Context) (map[string]any, error) {
	return c.object(ctx, "GET", "/pubkey", nil)
}

func (c *SidecarClient) object(ctx context.Context, method, path string, body map[string]any) (map[string]any, error) {
	answer, err := c.call(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	out, ok := answer.(map[string]any)
	if !ok {
		return nil, &SidecarError{Reason: "cannot reach the sidecar at " + c.url + ": the answer cannot be read as JSON"}
	}
	return out, nil
}

func (c *SidecarClient) call(ctx context.Context, method, path string, body map[string]any) (any, error) {
	if c.problem != nil {
		return nil, &SidecarError{Reason: c.problem.Error()}
	}
	unreachable := func(why string) error {
		return &SidecarError{Reason: "cannot reach the sidecar at " + c.url + ": " + why}
	}
	if math.IsNaN(c.timeout) || c.timeout < 0 {
		return nil, &SidecarError{Reason: "timeout is a number of seconds, or infinity for no limit"}
	}
	request := map[string]any{"fn": "sidecarRequest", "url": c.url, "method": method, "path": path, "savedToken": c.fromFile}
	if c.token != "" {
		request["token"] = c.token
	}
	if body != nil {
		if err := jsonArguments(body, 0); err != nil {
			return nil, &SidecarError{Reason: "the request has no JSON form (" + err.Error() + ")"}
		}
		request["body"] = body
	}
	answer, err := identityRule(request)
	if err != nil {
		return nil, &SidecarError{Reason: err.Error()}
	}
	if why, ok := answer["refusal"]; ok {
		return nil, &SidecarError{Reason: textOf(why)}
	}
	var at struct {
		Host        string   `json:"host"`
		Port        int      `json:"port"`
		TLS         bool     `json:"tls"`
		Addresses   []string `json:"addresses"`
		PrivateOnly bool     `json:"privateOnly"`
		TokenSent   bool     `json:"tokenSent"`
		Bytes       []byte   `json:"bytesB64"`
	}
	raw, err := json.Marshal(answer)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &at); err != nil {
		return nil, err
	}
	defer clear(at.Bytes)
	if c.timeout < 1e9 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(c.timeout*float64(time.Second)))
		defer cancel()
	}
	found := at.Addresses
	if found == nil {
		if found, err = c.network.addresses(ctx, at.Host); err != nil {
			return nil, unreachable(err.Error())
		}
	}
	if at.PrivateOnly {
		kept, err := identityRule(map[string]any{"fn": "nearbyAddresses", "ips": found, "host": at.Host})
		if err != nil {
			return nil, &SidecarError{Reason: err.Error()}
		}
		if why, ok := kept["refusal"]; ok {
			return nil, &SidecarError{Reason: textOf(why)}
		}
		found = nil
		if err := json.Unmarshal(kept["ips"], &found); err != nil {
			return nil, err
		}
	}
	conn, err := c.network.open(ctx, found, at.Port, at.Host, at.TLS)
	if err != nil {
		return nil, unreachable(err.Error())
	}
	defer conn.Close()
	text, err := exchange(ctx, conn, at.Bytes, "sidecar")
	var refused *httpRefused
	if errors.As(err, &refused) && refused.status >= 400 && refused.status < 600 {
		why := refused.why
		if refused.status == 401 && c.token != "" && !at.TokenSent {
			why += " (the token in ~/.vouch/sidecar-token is sent only to a sidecar on this machine: pass the token as token or VOUCH_SIDECAR_TOKEN)"
		}
		return nil, &SidecarError{Status: refused.status, Reason: why}
	}
	if err != nil {
		return nil, unreachable(err.Error())
	}
	var out any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return nil, unreachable("the answer cannot be read as JSON")
	}
	return out, nil
}
