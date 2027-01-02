package signer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
)

// Count a job card at a vitals service, for guards on many servers.
//
// A job card's limits hold for the whole family of agents, so every guard
// must count in one place. When the guards run on different servers, that
// place is the vitals service the card counts at (vouch vitals --counter).
// Give each guard a VitalsJobStore:
//
//	store, err := signer.NewVitalsJobStore("http://127.0.0.1:8088", signer.VitalsJobStoreOptions{Vitals: vitalsDID, StoreID: storeID, MLDSAKey: vitalsMLDSAKey})
//	guard, err := signer.NewGuard(policy, signer.WithGuardJobStore(store))
//
// For each call under the card, the guard sends the signed call to the
// vitals service (POST /count). The vitals service checks the call again
// itself, counts it in its own store, and signs its answer with both of its
// keys. The guard takes the answer only when it is that vitals service's
// answer to this very call and this very request (the core's
// job.countVerify), with both signatures: MLDSAKey checks the second.
//
// Once the count says yes, the guard takes a last look (POST /still-allowed)
// as its last step before it allows the call. A stop that landed after the
// count, or a counter that cannot answer at that moment, refuses the call;
// the slot it took stays used, so a limit is never passed.
//
// When no answer comes within Timeout (2 seconds by default), the guard
// sends the very same request once more: the vitals service keeps each
// answer for 30 seconds and gives a request sent again the same answer,
// counted once, so a slow counter is waited for and not taken for a missing
// one. When the second try gets no answer either, or an answer does not
// check out, the call is refused as job_store_unavailable, free calls too.
//
// A slot can be used by a call that never runs, and this is the only way the
// count and the calls that ran can differ: the counter counted the call, and
// then the guard refused it, because neither answer came back in time, or
// because the last look found the job stopped or got no answer. A call never
// runs without its slot, so a limit is never passed.
//
// This is the same store as the Python vouch.job.vitals.VitalsJobStore and
// the TypeScript VitalsJobStore.

// MaxVitalsAnswerBytes is the longest answer read from a vitals service.
const MaxVitalsAnswerBytes = 64 * 1024

// DefaultVitalsTimeout is how long a guard waits for the vitals service.
const DefaultVitalsTimeout = 2 * time.Second

// VitalsJobStoreOptions says which vitals service counts the card, and how.
type VitalsJobStoreOptions struct {
	// Vitals is the vitals service's DID (a did:key). Only answers signed
	// by it count.
	Vitals string
	// StoreID is the id of the store the vitals service counts in: the
	// card's countedAt.store, or the vitals DID when the card names
	// countedAt.vitals.
	StoreID string
	// Token is the vitals service's count token (VOUCH_VITALS_COUNT_TOKEN),
	// sent as Authorization: Bearer. A vitals service that listens beyond
	// this machine requires it.
	Token string
	// Timeout is how long to wait for an answer (0: 2 seconds, at most 30
	// seconds). Past it, the same request is sent once more; past a second
	// wait, the call is refused.
	Timeout time.Duration
	// MLDSAKey is the vitals service's ML-DSA key ("u..."), which checks the
	// second signature of its answers. `vouch vitals` prints it when it
	// starts. A guard whose policy pins the key in trust.keys, or trusts the
	// owner of a card that names it (countedAt.vitalsKeys), finds it there
	// (new in 5.1.0).
	MLDSAKey string
	// RequirePostQuantum nil, the default, means true: an answer needs both
	// signatures. Bool(false) takes an answer on its Ed25519 signature
	// alone, for a vitals service on an older version (new in 5.1.0).
	RequirePostQuantum *bool
}

// VitalsJobStore is the job counter at a vitals service, over POST /count.
// Give it to every guard of the job with WithGuardJobStore.
type VitalsJobStore struct {
	url     string
	vitals  string
	storeID string
	token   string
	timeout time.Duration
	client  *http.Client
	// mldsaKey is the vitals service's ML-DSA key, "" when nobody named it.
	mldsaKey           string
	requirePostQuantum bool
}

// errNoReply is a request that got nothing back in time: down, slow or cut
// off. Only such a request is sent once more.
var errNoReply = errors.New("the vitals service could not be reached")

// NewVitalsJobStore is the counter at the vitals service at address. Plain
// http goes only to this machine; https to any other.
func NewVitalsJobStore(address string, opts VitalsJobStoreOptions) (*VitalsJobStore, error) {
	parts, err := url.Parse(address)
	if err != nil || (parts.Scheme != "http" && parts.Scheme != "https") || parts.Hostname() == "" {
		return nil, fmt.Errorf("%q is not a vitals service address: use http(s)://host:port", address)
	}
	if parts.User != nil {
		return nil, errors.New("a vitals service address holds no user name or password")
	}
	if parts.Scheme == "http" && !loopbackHost(parts.Hostname()) {
		return nil, fmt.Errorf("%q is plain http to another machine: the signed calls and the count token "+
			"would travel in the clear. Use https (a TLS proxy in front of vouch vitals)", address)
	}
	if !strings.HasPrefix(opts.Vitals, "did:key:") {
		return nil, errors.New("Vitals must be the vitals service's did:key")
	}
	if opts.StoreID == "" {
		return nil, errors.New("StoreID must be the store the card counts at (countedAt.store)")
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultVitalsTimeout
	}
	if timeout < 0 || timeout > 30*time.Second {
		return nil, errors.New("Timeout must be more than 0 and at most 30 seconds")
	}
	if opts.MLDSAKey != "" {
		if alg, raw, err := MultikeyDecode(opts.MLDSAKey); err != nil || !isMLDSALevel(alg) || !usableMLDSA(raw) {
			return nil, errors.New("MLDSAKey must be the vitals service's ML-DSA key (u...)")
		}
	}
	return &VitalsJobStore{
		mldsaKey:           opts.MLDSAKey,
		requirePostQuantum: pqdefault.Resolve(opts.RequirePostQuantum),
		url:                parts.Scheme + "://" + parts.Host,
		vitals:             opts.Vitals,
		storeID:            opts.StoreID,
		token:              opts.Token,
		timeout:            timeout,
		client: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// StoreID is the store the vitals service counts in.
func (s *VitalsJobStore) StoreID() string { return s.storeID }

// usableMLDSA reports whether raw is an ML-DSA public key of some level.
func usableMLDSA(raw []byte) bool {
	_, err := ParseMLDSAPublicKey(raw)
	return err == nil
}

// withKey is this store with the vitals service's ML-DSA key, for the calls
// under one card that names it.
func (s *VitalsJobStore) withKey(mldsaKey string) *VitalsJobStore {
	keyed := *s
	keyed.mldsaKey = mldsaKey
	return &keyed
}

// signedCallCounter is a job store that counts signed calls somewhere else,
// such as a vitals service. The guard hands it the signed call and takes a
// last look there right before it allows the call.
type signedCallCounter interface {
	count(credential json.RawMessage, arguments map[string]any, livePass, sessionProof any, now string) map[string]any
	lastLook(credential json.RawMessage, now string) string
}

// Count counts one call at the vitals service: {answer, full?, request?}, as
// a store's Take (or Free) says it. credential is the signed call, as sent;
// livePass and sessionProof are what came beside it (nil when none). An
// answer that cannot be had or does not check out is unavailable, free
// calls too.
func (s *VitalsJobStore) Count(credential []byte, arguments map[string]any, livePass, sessionProof any, now string) map[string]any {
	return s.count(json.RawMessage(credential), arguments, livePass, sessionProof, now)
}

func (s *VitalsJobStore) count(credential json.RawMessage, arguments map[string]any, livePass, sessionProof any, now string) map[string]any {
	if arguments == nil {
		arguments = map[string]any{}
	}
	made, err := jobRule("job.countRequest", map[string]any{
		"credential":   credential,
		"arguments":    arguments,
		"livePass":     jsonObjectOf(livePass),
		"sessionProof": sessionProofOf(sessionProof),
	})
	if err != nil {
		return unavailable("the count request could not be made: " + err.Error())
	}
	request, _ := made["request"].(map[string]any)
	if request == nil {
		return unavailable("the count request could not be made")
	}
	asked := time.Now()
	reply, err := s.postOnceMore("/count", request)
	if err != nil {
		return unavailable(err.Error())
	}
	signed, ok := reply["answer"].(map[string]any)
	if !ok {
		said := "no answer"
		if reasons, ok := reply["reasons"].([]any); ok && len(reasons) > 0 {
			said = fmt.Sprint(reasons[0])
		}
		return unavailable("the vitals service did not count the call: " + said)
	}
	taken, err := s.verified("count", request, signed, now, asked)
	if err != nil {
		return unavailable("the count answer does not check out: " + err.Error())
	}
	return taken
}

// LastLook is the counter's word on the call's card right now: allowed,
// stopped, paused (the caller, or an agent above it), or unavailable when it
// cannot be had or does not check out.
// Nothing is counted. The guard asks this itself before it allows a call.
func (s *VitalsJobStore) LastLook(credential []byte, now string) string {
	return s.lastLook(json.RawMessage(credential), now)
}

func (s *VitalsJobStore) lastLook(credential json.RawMessage, now string) string {
	made, err := jobRule("job.countRequest", map[string]any{"credential": credential, "arguments": map[string]any{}})
	if err != nil {
		return "unavailable"
	}
	look := map[string]any{"credential": credential, "nonce": made["nonce"]}
	asked := time.Now()
	reply, err := s.postOnceMore("/still-allowed", look)
	if err != nil {
		return "unavailable"
	}
	signed, ok := reply["answer"].(map[string]any)
	if !ok {
		return "unavailable"
	}
	taken, err := s.verified("look", look, signed, now, asked)
	if err != nil {
		return "unavailable"
	}
	if answer, _ := taken["answer"].(string); answer == "allowed" || answer == "stopped" || answer == "paused" {
		return answer
	}
	return "unavailable"
}

// StillAllowed is true only when the counter says, signed for this call,
// that calls under its card may still run.
func (s *VitalsJobStore) StillAllowed(credential []byte, now string) bool {
	return s.LastLook(credential, now) == "allowed"
}

// mostWaitedSeconds is the most seconds of waiting an answer's check counts
// (the core's MOST_WAITED_SECONDS): two tries at the longest wait, 30 seconds.
const mostWaitedSeconds = 120

// verified is what the vitals service said in signed: its answer of kind
// (count or look) to the very body sent, from this store, fresh. An error
// for anything else, such as an answer to another route or another body.
// With no now, the time is the time now. asked is when the body was sent:
// an answer that came slowly, but within this store's wait, is checked as
// fresh when it came, now plus the seconds waited.
func (s *VitalsJobStore) verified(kind string, sent, signed map[string]any, now string, asked time.Time) (map[string]any, error) {
	if s.requirePostQuantum && s.mldsaKey == "" {
		return nil, fmt.Errorf("mldsa_key_missing: the ML-DSA key of the vitals service %s is not known, so the "+
			"second signature of its answer cannot be checked. Give the one `vouch vitals` prints when it starts: "+
			"MLDSAKey: \"u...\". For a service on an older version, give RequirePostQuantum: signer.Bool(false)",
			shown.DID(s.vitals))
	}
	var second any
	if s.mldsaKey != "" {
		second = s.mldsaKey
	}
	waited := 0
	if now == "" {
		now = jobNowOr("")
	} else if !asked.IsZero() {
		waited = int(math.Ceil(time.Since(asked).Seconds()))
		waited = min(max(waited, 0), mostWaitedSeconds)
	}
	out, err := jobRule("job.countVerify", map[string]any{
		"answer":             signed,
		"vitals":             s.vitals,
		"mldsaPublicKey":     second,
		"requirePostQuantum": s.requirePostQuantum,
		"kind":               kind,
		"request":            sent,
		"store":              s.storeID,
		"now":                now,
		"waited":             waited,
	})
	if err != nil {
		return nil, err
	}
	said, ok := out["said"].(map[string]any)
	if !ok {
		return nil, errors.New("the core gave no answer")
	}
	return said, nil
}

// Take is refused: a vitals counter needs the signed call, which a Guard
// given this store hands it.
func (s *VitalsJobStore) Take(map[string]any, map[string]any, string) map[string]any {
	return unavailable("a vitals counter needs the signed call: give this store to a Guard")
}

// Free is refused, as Take.
func (s *VitalsJobStore) Free(map[string]any) map[string]any {
	return s.Take(nil, nil, "")
}

// Stop is done at the vitals service, with the owner's key.
func (s *VitalsJobStore) Stop(map[string]any, map[string]any, string) error {
	return errors.New("stop the job at the vitals service with the owner's key: vouch revoke <card file> --vitals <url>")
}

// Read is done at the vitals service, by the owner.
func (s *VitalsJobStore) Read() (map[string]any, error) {
	return nil, errors.New("the counts are at the vitals service; the owner reads them there: " +
		"vouch job approve <n> --vitals <url> --card <card file>")
}

// Approve is done at the vitals service, by the owner.
func (s *VitalsJobStore) Approve(int, map[string]any, map[string]any, string) error {
	return errors.New("approve the request at the vitals service: vouch job approve <n> --vitals <url> --card <card file>")
}

// postOnceMore posts body, and once more when nothing came back in time:
// the vitals service gives a request sent again the same answer.
func (s *VitalsJobStore) postOnceMore(path string, body map[string]any) (map[string]any, error) {
	reply, err := s.post(path, body)
	if errors.Is(err, errNoReply) {
		reply, err = s.post(path, body)
	}
	return reply, err
}

func (s *VitalsJobStore) post(path string, body map[string]any) (map[string]any, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequest(http.MethodPost, s.url+path, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	if s.token != "" {
		request.Header.Set("Authorization", "Bearer "+s.token)
	}
	response, err := s.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w (%T)", errNoReply, errors.Unwrap(err))
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return nil, errors.New("the vitals service sent a redirect")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxVitalsAnswerBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w (the answer was cut off)", errNoReply)
	}
	if len(raw) > MaxVitalsAnswerBytes {
		return nil, errors.New("the vitals service's answer is too large")
	}
	var reply map[string]any
	if err := core.IntoNumbers(raw, &reply); err != nil || reply == nil {
		return nil, errors.New("the vitals service's answer is not a JSON object")
	}
	return reply, nil
}

// jsonObjectOf is v when it is a JSON object (a map, or its text), else nil.
func jsonObjectOf(v any) any {
	switch value := v.(type) {
	case map[string]any:
		return value
	case json.RawMessage:
		return objectText([]byte(value))
	case []byte:
		return objectText(value)
	case string:
		return objectText([]byte(value))
	}
	return nil
}

// sessionProofOf is a session proof as it goes in a request: one proof, or
// the list of two (Ed25519 and ML-DSA), from its value or its JSON. Nil for
// anything else.
func sessionProofOf(v any) any {
	switch value := v.(type) {
	case []any:
		return value
	case json.RawMessage, []byte, string:
		var text []byte
		switch t := value.(type) {
		case json.RawMessage:
			text = t
		case []byte:
			text = t
		case string:
			text = []byte(t)
		}
		var list []any
		if json.Unmarshal(text, &list) == nil && list != nil {
			return json.RawMessage(text)
		}
	}
	return jsonObjectOf(v)
}

func objectText(text []byte) any {
	var object map[string]any
	if json.Unmarshal(text, &object) != nil || object == nil {
		return nil
	}
	return json.RawMessage(text)
}

func unavailable(why string) map[string]any {
	return map[string]any{"answer": "unavailable", "why": why}
}

// loopbackHost: whether host is this machine.
func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return address.String() == "::1" || (address.Is4() && address.IsLoopback())
}
