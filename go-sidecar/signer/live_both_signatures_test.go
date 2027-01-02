package signer_test

// Live messages with both signatures, Ed25519 and ML-DSA: heartbeats, live
// passes, job passes, session proofs and a counter's answers. The second key
// always comes from a place the reader trusts already. Then a whole call
// under a card from Go against a Python vitals service, and what an attacker
// would send: a second proof cut off, changed, or by another key, and a
// heartbeat sent twice.

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// bothByDefault runs the rest of a test with the real post-quantum defaults
// (TestMain turns them off for the older tests).
func bothByDefault(t *testing.T) {
	t.Helper()
	before := pqdefault.Classical
	pqdefault.Classical = false
	t.Cleanup(func() { pqdefault.Classical = before })
}

func newIdentity(t *testing.T) *signer.AgentIdentity {
	t.Helper()
	a, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// withoutMLDSA is an identity with no ML-DSA key.
func withoutMLDSA(t *testing.T) *signer.AgentIdentity {
	t.Helper()
	before := pqdefault.Classical
	pqdefault.Classical = true
	defer func() { pqdefault.Classical = before }()
	return newIdentity(t)
}

func lineOf(t *testing.T, a *signer.AgentIdentity) string {
	t.Helper()
	line, err := a.AgentLine()
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func mldsaOf(t *testing.T, a *signer.AgentIdentity) string {
	t.Helper()
	key, err := a.Signer().PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func proofsOf(v map[string]any) []any {
	list, _ := v["proof"].([]any)
	if list == nil {
		if many, ok := v["proof"].([]map[string]any); ok {
			for _, p := range many {
				list = append(list, p)
			}
		}
	}
	return list
}

// roundTrip is v as it travels: JSON and back.
func roundTrip(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func reasonsOf(t *testing.T, v *signer.Vitals, heartbeat any) []string {
	t.Helper()
	_, err := v.Check(heartbeat)
	if err == nil {
		return nil
	}
	refused, ok := err.(*signer.HeartbeatRefused)
	if !ok {
		t.Fatalf("not a refusal: %v", err)
	}
	return refused.Reasons
}

func session(t *testing.T, a *signer.AgentIdentity, to string, opts signer.HeartbeatOptions) *signer.HeartbeatSession {
	t.Helper()
	h, err := signer.NewSignerHeartbeatSessionWith(a.Signer(), opts, to)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestBothSignaturesOnAHeartbeatAndItsLivePass(t *testing.T) {
	bothByDefault(t)
	agent, identity, other := newIdentity(t), newIdentity(t), newIdentity(t)
	vitals, err := signer.NewVitals(identity, signer.WithAgentKeys(lineOf(t, agent)))
	if err != nil {
		t.Fatal(err)
	}
	heartbeat, err := session(t, agent, vitals.DID(), signer.HeartbeatOptions{}).Build()
	if err != nil {
		t.Fatal(err)
	}
	heartbeat = roundTrip(t, heartbeat)
	if n := len(proofsOf(heartbeat)); n != 2 {
		t.Fatalf("the heartbeat has %d proofs, want 2", n)
	}
	pass, err := vitals.Check(heartbeat)
	if err != nil {
		t.Fatal(err)
	}
	pass = roundTrip(t, pass)
	if n := len(proofsOf(pass)); n != 2 {
		t.Fatalf("the live pass has %d proofs, want 2", n)
	}
	did := vitals.DID()
	check := func(pass any, mldsa string, opts signer.LivePassOptions) string {
		if mldsa != "" {
			opts.MLDSAKeys = map[string]string{did: mldsa}
		}
		verdict, err := signer.VerifyLivePass(pass, map[string]string{did: ""}, opts)
		if err != nil {
			t.Fatal(err)
		}
		return verdict.Reason
	}
	if got := check(pass, mldsaOf(t, identity), signer.LivePassOptions{}); got != "live_pass_ok" {
		t.Fatalf("both keys: %s", got)
	}
	if got := check(pass, "", signer.LivePassOptions{}); !strings.HasPrefix(got, "mldsa_key_missing") {
		t.Fatalf("the Ed25519 key alone: %s", got)
	}
	cut := roundTrip(t, pass)
	cut["proof"] = proofsOf(pass)[0]
	if got := check(cut, mldsaOf(t, identity), signer.LivePassOptions{}); !strings.HasPrefix(got, "post_quantum_required") {
		t.Fatalf("one signature: %s", got)
	}
	if got := check(cut, "", signer.LivePassOptions{RequirePostQuantum: signer.Bool(false)}); got != "live_pass_ok" {
		t.Fatalf("one signature, asked for one: %s", got)
	}
	if got := check(pass, mldsaOf(t, other), signer.LivePassOptions{}); got == "live_pass_ok" {
		t.Fatal("a live pass checked under another ML-DSA key")
	}
}

func TestAHeartbeatWithOneSignatureOrAnUnknownKeyIsRefused(t *testing.T) {
	bothByDefault(t)
	agent, identity, other := newIdentity(t), newIdentity(t), newIdentity(t)
	heartbeat, err := session(t, agent, identity.DID(), signer.HeartbeatOptions{}).Build()
	if err != nil {
		t.Fatal(err)
	}
	heartbeat = roundTrip(t, heartbeat)
	vitals, err := signer.NewVitals(identity)
	if err != nil {
		t.Fatal(err)
	}
	// Nobody gave the agent's ML-DSA key.
	if got := reasonsOf(t, vitals, heartbeat); len(got) != 1 || got[0] != "mldsa_key_missing" {
		t.Fatalf("no key: %v", got)
	}
	// A key that is not the agent's.
	wrong, err := signer.NewVitals(identity, signer.WithVitalsSetting("agentKeys", map[string]any{
		agent.DID(): map[string]any{"mldsa": mldsaOf(t, other)},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := reasonsOf(t, wrong, heartbeat); len(got) != 1 || got[0] != "signature_invalid" {
		t.Fatalf("another key: %v", got)
	}
	if err := vitals.TrustAgent(lineOf(t, agent)); err != nil {
		t.Fatal(err)
	}
	proofs := proofsOf(heartbeat)
	cut := roundTrip(t, heartbeat)
	cut["proof"] = proofs[0]
	if got := reasonsOf(t, vitals, cut); len(got) != 1 || got[0] != "post_quantum_required" {
		t.Fatalf("one signature: %v", got)
	}
	changed := roundTrip(t, heartbeat)
	second := roundTrip(t, proofs[1])
	second["proofValue"] = "u" + strings.Repeat("A", 3227)
	changed["proof"] = []any{proofs[0], second}
	if got := reasonsOf(t, vitals, changed); len(got) != 1 || got[0] != "signature_invalid" {
		t.Fatalf("a changed second signature: %v", got)
	}
	if got := reasonsOf(t, vitals, heartbeat); len(got) != 0 {
		t.Fatalf("the heartbeat itself: %v", got)
	}
	// The same heartbeat again.
	if got := reasonsOf(t, vitals, heartbeat); len(got) == 0 {
		t.Fatal("a heartbeat sent twice was taken twice")
	}
}

func TestALiveMessageIsNeverSignedQuietlyWithOneKey(t *testing.T) {
	bothByDefault(t)
	agent, identity := withoutMLDSA(t), newIdentity(t)
	_, err := signer.NewSignerHeartbeatSessionWith(agent.Signer(), signer.HeartbeatOptions{}, identity.DID())
	if err == nil || !strings.Contains(err.Error(), "--add-post-quantum-key") || !strings.Contains(err.Error(), "PostQuantum: signer.Bool(false)") {
		t.Fatalf("a signer with no ML-DSA key: %v", err)
	}
	if _, err := agent.Heartbeat(identity.DID()); err == nil {
		t.Fatal("an agent with no ML-DSA key made a heartbeat")
	}
	if _, err := signer.NewVitals(agent); err == nil || !strings.Contains(err.Error(), `WithVitalsSetting("postQuantum", false)`) {
		t.Fatalf("a vitals service with no ML-DSA key: %v", err)
	}
	// The opt-out on both sides.
	heartbeat, err := session(t, agent, identity.DID(), signer.HeartbeatOptions{PostQuantum: signer.Bool(false)}).Build()
	if err != nil {
		t.Fatal(err)
	}
	heartbeat = roundTrip(t, heartbeat)
	if _, many := heartbeat["proof"].([]any); many {
		t.Fatal("one signature was asked for")
	}
	older, err := signer.NewVitals(identity, signer.WithVitalsSetting("postQuantum", false), signer.WithVitalsSetting("requirePostQuantum", false))
	if err != nil {
		t.Fatal(err)
	}
	pass, err := older.Check(heartbeat)
	if err != nil {
		t.Fatal(err)
	}
	if _, many := roundTrip(t, pass)["proof"].([]any); many {
		t.Fatal("the live pass has two signatures, and one was asked for")
	}
	// A service that asks for both refuses it.
	strict, err := signer.NewVitals(identity, signer.WithAgentKeys(lineOf(t, newIdentity(t))))
	if err != nil {
		t.Fatal(err)
	}
	if got := reasonsOf(t, strict, heartbeat); len(got) == 0 {
		t.Fatal("a heartbeat with one signature was taken")
	}
}

func TestAnAgentsHeartbeatsKeepHowTheyWereOpened(t *testing.T) {
	bothByDefault(t)
	agent, identity := newIdentity(t), newIdentity(t)
	vitals, err := signer.NewVitals(identity, signer.WithAgentKeys(lineOf(t, agent)))
	if err != nil {
		t.Fatal(err)
	}
	defer agent.StopHeartbeats()
	if err := agent.StartHeartbeats(vitals, time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	if pass := agent.LivePass(); pass == nil || len(proofsOf(roundTrip(t, pass))) != 2 {
		t.Fatalf("the timer's live pass: %v", pass)
	}
	agent.StopHeartbeats()
	if err := agent.StartHeartbeats(vitals, time.Hour, nil, signer.HeartbeatSigning{PostQuantum: signer.Bool(false)}); err != nil {
		t.Fatal(err)
	}
	if agent.LivePass() != nil {
		t.Fatal("a heartbeat with one signature got a live pass from a service that asks for two")
	}
}

func TestASessionKeyComesWithAnMLDSAKey(t *testing.T) {
	bothByDefault(t)
	agent, identity := newIdentity(t), newIdentity(t)
	h := session(t, agent, identity.DID(), signer.HeartbeatOptions{SessionKey: true})
	opening, err := h.Build()
	if err != nil {
		t.Fatal(err)
	}
	opening = roundTrip(t, opening)
	key, _ := opening["sessionMldsaKey"].(string)
	if !strings.HasPrefix(key, "u") || key != h.SessionMLDSAKey() || key == mldsaOf(t, agent) {
		t.Fatalf("the opening names %q, the session holds %q", key, h.SessionMLDSAKey())
	}
	one := session(t, agent, identity.DID(), signer.HeartbeatOptions{SessionKey: true, PostQuantum: signer.Bool(false)})
	opening, err = one.Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, named := roundTrip(t, opening)["sessionMldsaKey"]; named || one.SessionMLDSAKey() != "" {
		t.Fatal("a session signed with one key named an ML-DSA session key")
	}
}

func guardPolicyDoc(vitals string, keys map[string]any, more map[string]any) map[string]any {
	doc := map[string]any{
		"target": "billing", "checks": map[string]any{"revocation": false}, "audit": false,
		"trust":     map[string]any{"issuers": []any{vitals}, "keys": keys},
		"heartbeat": map[string]any{"vitals": []any{vitals}},
		"rules":     allowAll,
	}
	for name, value := range more {
		doc[name] = value
	}
	return doc
}

func TestAGuardNeedsTheVitalsServicesMLDSAKey(t *testing.T) {
	bothByDefault(t)
	identity := newIdentity(t)
	did := identity.DID()
	ed := strings.TrimPrefix(did, "did:key:")
	_, err := loadPolicy(t, guardPolicyDoc(did, map[string]any{}, nil)).Guard(signer.WithGuardLog(nil))
	if err == nil || !strings.Contains(err.Error(), "vouch whoami --mldsa-key") || !strings.Contains(err.Error(), "requirePostQuantum to false") {
		t.Fatalf("no ML-DSA key: %v", err)
	}
	pinned := map[string]any{did: map[string]any{"ed25519": ed, "mldsa": mldsaOf(t, identity)}}
	if _, err := loadPolicy(t, guardPolicyDoc(did, pinned, nil)).Guard(signer.WithGuardLog(nil)); err != nil {
		t.Fatal(err)
	}
	one := map[string]any{"credential": map[string]any{"requirePostQuantum": false}}
	if _, err := loadPolicy(t, guardPolicyDoc(did, map[string]any{}, one)).Guard(signer.WithGuardLog(nil)); err != nil {
		t.Fatal(err)
	}
}

func TestAVitalsJobStoreNeedsTheServicesMLDSAKey(t *testing.T) {
	bothByDefault(t)
	identity := newIdentity(t)
	if _, err := signer.NewVitalsJobStore("http://127.0.0.1:1", signer.VitalsJobStoreOptions{
		Vitals: identity.DID(), StoreID: identity.DID(), MLDSAKey: "uNotAKey",
	}); err == nil {
		t.Fatal("a store took a key that is no ML-DSA key")
	}
	// A service that answers: the answer is not taken, and the log says why.
	answers := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"answer": {"answer": "allowed"}}`))
	}))
	defer answers.Close()
	store, err := signer.NewVitalsJobStore(answers.URL, signer.VitalsJobStoreOptions{Vitals: identity.DID(), StoreID: identity.DID()})
	if err != nil {
		t.Fatal(err)
	}
	agent := newIdentity(t)
	call, err := agent.Sign(signer.SignOptions{Intent: map[string]any{"action": "read", "target": "billing", "resource": "x"}})
	if err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(call)
	said := store.Count(text, nil, nil, nil, "")
	if why, _ := said["why"].(string); said["answer"] != "unavailable" || !strings.Contains(why, "mldsa_key_missing") {
		t.Fatalf("a count with no key: %v", said)
	}
}

// pythonJobVitals is the Python vitals service of
// packages/sdk-ts/tests/helpers/vitals_job_pass.py, with both signatures: it
// trusts owner, knows agent's key, and gives job passes.
type pythonJobVitals struct {
	URL, Vitals, MLDSA string
}

func startPythonJobVitals(t *testing.T, owner, agent string) pythonJobVitals {
	t.Helper()
	root := repoRoot(t)
	python := pythonForVitals()
	probe := exec.Command(python, "-c", "import uvicorn, vouch.servers.vitals.count")
	probe.Env = pythonEnv(root, t.TempDir())
	if err := probe.Run(); err != nil {
		why := python + " cannot run a vitals service: install the Python package with pip install -e \".[vitals]\", or set VOUCH_PYTHON"
		if os.Getenv("CI") == "true" {
			t.Fatal(why)
		}
		t.Skip(why)
	}
	script := filepath.Join(root, "packages", "sdk-ts", "tests", "helpers", "vitals_job_pass.py")
	cmd := exec.Command(python, script, owner, "--both-signatures", agent)
	cmd.Env = pythonEnv(root, t.TempDir())
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
		}
	})
	lines := bufio.NewScanner(out)
	if !lines.Scan() {
		t.Fatal("the Python vitals service said nothing")
	}
	var started struct {
		URL    string `json:"url"`
		Vitals string `json:"vitals"`
		MLDSA  string `json:"mldsa"`
	}
	if err := json.Unmarshal(lines.Bytes(), &started); err != nil || started.MLDSA == "" {
		t.Fatalf("the Python vitals service said %q", lines.Text())
	}
	return pythonJobVitals{started.URL, started.Vitals, started.MLDSA}
}

// httpTarget sends heartbeats to a vitals service over HTTP.
type httpTarget struct{ url, did string }

func (h httpTarget) DID() string { return h.did }

func (h httpTarget) Answer(heartbeat any) (map[string]any, error) {
	return postJSON(h.url+"/heartbeat", heartbeat)
}

func postJSON(url string, body any) (map[string]any, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	response, err := http.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	text, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var answer map[string]any
	return answer, json.Unmarshal(text, &answer)
}

func jobCore(t *testing.T, fn string, request map[string]any) map[string]any {
	t.Helper()
	request["fn"] = fn
	raw, err := core.JobRules(request)
	if err != nil {
		t.Fatalf("%s: %v", fn, err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func b64(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }

func hexOf(raw []byte) string { return hex.EncodeToString(raw) }

func TestACallUnderACardCarriesBothSignaturesFromEndToEnd(t *testing.T) {
	bothByDefault(t)
	owner, lead := newIdentity(t), newIdentity(t)
	vitals := startPythonJobVitals(t, lineOf(t, owner), lineOf(t, lead))
	card, err := signer.IssueJobCardForTest(owner, lineOf(t, lead), map[string]any{
		"title": "Look up customers", "endsIn": 3600, "vitals": vitals.Vitals + "=" + vitals.MLDSA,
		"lines": []any{map[string]any{"action": "crm_lookup", "max": 20}},
	}, "", "acme-dev")
	if err != nil {
		t.Fatal(err)
	}
	card = roundTrip(t, card)
	counted := card["credentialSubject"].(map[string]any)["intent"].(map[string]any)["policy"].(map[string]any)["job"].(map[string]any)["countedAt"].(map[string]any)
	if keys, _ := counted["vitalsKeys"].(map[string]any); keys["mldsa"] != vitals.MLDSA {
		t.Fatalf("the card does not name its vitals service's ML-DSA key: %v", counted)
	}

	// The lead's heartbeats, with both signatures and a session key.
	h := session(t, lead, vitals.Vitals, signer.HeartbeatOptions{SessionKey: true})
	sent := h.Send(httpTarget{vitals.URL, vitals.Vitals}, false)
	if sent.LivePass == nil {
		t.Fatalf("no live pass: %s %s", sent.Outcome, sent.Problem)
	}
	if n := len(proofsOf(roundTrip(t, sent.LivePass))); n != 2 {
		t.Fatalf("the live pass has %d proofs", n)
	}
	sessionID, seed, secret, public := signer.SessionJobKeysForTest(h)
	if secret == nil {
		t.Fatal("the session holds no ML-DSA key")
	}
	context := jobCore(t, "job.passContext", map[string]any{"credential": card})["job"].(map[string]any)
	agentSeed, agentSecret, agentPublic := signer.AgentKeysForTest(lead)
	request := jobCore(t, "job.passRequestBuild", map[string]any{
		"agent": lead.DID(), "agentSeed": agentSeed, "sessionId": sessionID, "sessionKey": h.SessionKey(),
		"sessionMldsaKey": h.SessionMLDSAKey(), "card": context["cardDigest"], "created": time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"mldsaSecretKey": b64(agentSecret), "mldsaPublicKey": b64(agentPublic),
	})["request"]
	answer, err := postJSON(vitals.URL+"/job-pass", map[string]any{"request": request, "jobCard": card})
	if err != nil {
		t.Fatal(err)
	}
	jobPass, _ := answer["jobPass"].(map[string]any)
	if jobPass == nil || len(proofsOf(jobPass)) != 2 {
		t.Fatalf("the job pass: %v", answer)
	}
	if named := jobPass["credentialSubject"].(map[string]any)["sessionMldsaKey"]; named != h.SessionMLDSAKey() {
		t.Fatalf("the job pass names %v", named)
	}

	guard := func(more map[string]any, store signer.VitalsJobStoreOptions) *signer.Guard {
		t.Helper()
		keys := map[string]any{owner.DID(): map[string]any{"ed25519": strings.TrimPrefix(owner.DID(), "did:key:"), "mldsa": mldsaOf(t, owner)}}
		for did, key := range more {
			keys[did] = key
		}
		store.Vitals, store.StoreID = vitals.Vitals, vitals.Vitals
		counter, err := signer.NewVitalsJobStore(vitals.URL, store)
		if err != nil {
			t.Fatal(err)
		}
		g, err := loadPolicy(t, map[string]any{
			"target": "acme-dev", "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
			"trust": map[string]any{"roots": []any{owner.DID()}, "keys": keys},
		}).Guard(signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardLog(nil), signer.WithGuardJobStore(counter))
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	cardID := strings.TrimPrefix(card["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"].(string), "job:")
	n := 0
	call := func(g *signer.Guard, change func(pass map[string]any, proof []any, credential map[string]any) (any, any)) signer.GuardDecision {
		t.Helper()
		n++
		args := map[string]any{"customer_id": "C" + strings.Repeat("1", n)}
		resource, err := signer.JobCallResource(cardID, args)
		if err != nil {
			t.Fatal(err)
		}
		credential, err := lead.Sign(signer.SignOptions{
			Intent:           map[string]any{"action": "crm_lookup", "target": "acme-dev", "resource": resource},
			ParentCredential: card,
		})
		if err != nil {
			t.Fatal(err)
		}
		credential = roundTrip(t, credential)
		proof := jobCore(t, "job.sessionProofBuild", map[string]any{
			"call": credential, "sessionSeed": hexOf(seed), "created": time.Now().UTC().Format("2006-01-02T15:04:05Z"),
			"mldsaSecretKey": b64(secret), "mldsaPublicKey": b64(public),
		})["sessionProof"].([]any)
		var livePass, sessionProof any = roundTrip(t, jobPass), proof
		if change != nil {
			livePass, sessionProof = change(roundTrip(t, jobPass), proof, credential)
		}
		return g.Check(credential, signer.GuardCall{
			Action: "crm_lookup", Resource: resource, Arguments: args, LivePass: livePass, SessionProof: sessionProof,
		})
	}
	codeOf := func(d signer.GuardDecision) string {
		if d.Allowed {
			return "allowed"
		}
		if d.Code != "" {
			return d.Code
		}
		return d.Reason + ": " + d.Note
	}

	// The card names the service's key, and the policy pins the card's owner.
	own := guard(nil, signer.VitalsJobStoreOptions{})
	if got := codeOf(call(own, nil)); got != "allowed" {
		t.Fatalf("both signatures: %s", got)
	}
	// The session proof with its second proof cut off, changed, or by another key.
	if got := codeOf(call(own, func(p map[string]any, s []any, c map[string]any) (any, any) { return p, s[0] })); got != "job_session_proof_invalid" {
		t.Fatalf("one session proof: %s", got)
	}
	if got := codeOf(call(own, func(p map[string]any, s []any, c map[string]any) (any, any) {
		second := roundTrip(t, s[1])
		second["proofValue"] = "u" + strings.Repeat("A", 3227)
		return p, []any{s[0], second}
	})); got != "job_session_proof_invalid" {
		t.Fatalf("a changed session proof: %s", got)
	}
	other := session(t, lead, vitals.Vitals, signer.HeartbeatOptions{SessionKey: true})
	if _, err := other.Build(); err != nil {
		t.Fatal(err)
	}
	_, _, otherSecret, otherPublic := signer.SessionJobKeysForTest(other)
	if got := codeOf(call(own, func(p map[string]any, s []any, c map[string]any) (any, any) {
		thief := jobCore(t, "job.sessionProofBuild", map[string]any{
			"call": c, "sessionSeed": hexOf(seed), "created": time.Now().UTC().Format("2006-01-02T15:04:05Z"),
			"mldsaSecretKey": b64(otherSecret), "mldsaPublicKey": b64(otherPublic),
		})["sessionProof"].([]any)
		return p, []any{s[0], thief[1]}
	})); got != "job_session_proof_invalid" {
		t.Fatalf("a second session proof by another key: %s", got)
	}
	// The job pass with one signature.
	if got := codeOf(call(own, func(p map[string]any, s []any, c map[string]any) (any, any) {
		p["proof"] = proofsOf(p)[0]
		return p, s
	})); got == "allowed" {
		t.Fatal("a job pass with one signature was taken")
	}
	// The same call sent again.
	resource, _ := signer.JobCallResource(cardID, map[string]any{"customer_id": "again"})
	credential, err := lead.Sign(signer.SignOptions{
		Intent:           map[string]any{"action": "crm_lookup", "target": "acme-dev", "resource": resource},
		ParentCredential: card,
	})
	if err != nil {
		t.Fatal(err)
	}
	credential = roundTrip(t, credential)
	proof := jobCore(t, "job.sessionProofBuild", map[string]any{
		"call": credential, "sessionSeed": hexOf(seed), "created": time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"mldsaSecretKey": b64(secret), "mldsaPublicKey": b64(public),
	})["sessionProof"]
	again := signer.GuardCall{Action: "crm_lookup", Resource: resource, Arguments: map[string]any{"customer_id": "again"}, LivePass: jobPass, SessionProof: proof}
	if got := codeOf(own.Check(credential, again)); got != "allowed" {
		t.Fatalf("the call: %s", got)
	}
	if got := codeOf(own.Check(credential, again)); got == "allowed" {
		t.Fatal("a call sent twice ran twice")
	}

	// The policy pins another key for the vitals service: the card does not
	// stand above that.
	wrong := map[string]any{vitals.Vitals: map[string]any{"ed25519": strings.TrimPrefix(vitals.Vitals, "did:key:"), "mldsa": mldsaOf(t, lead)}}
	if got := codeOf(call(guard(wrong, signer.VitalsJobStoreOptions{}), nil)); got != "job_pass_wrong_vitals" {
		t.Fatalf("another pinned key: %s", got)
	}
	// The store was given another key: its answers do not check out.
	if got := codeOf(call(guard(nil, signer.VitalsJobStoreOptions{MLDSAKey: mldsaOf(t, lead)}), nil)); got == "allowed" {
		t.Fatal("a count answer was taken under another ML-DSA key")
	}
}

// The shared session proof vector (test-vectors/job/session-proof.json): the
// core's rules, as the Go guard hands them the proof that came with a call.
func TestSessionProofVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "job", "session-proof.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		SessionMldsaKey, MldsaSecretKey, MldsaPublicKey, SessionSeed, SessionKey, Created string
		Call                                                                              map[string]any
		OneSignature                                                                      map[string]any
		Checks                                                                            []struct {
			What         string         `json:"what"`
			SessionProof any            `json:"sessionProof"`
			Call         map[string]any `json:"call"`
			Now          string         `json:"now"`
			OK           bool           `json:"ok"`
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	one := jobCore(t, "job.sessionProofBuild", map[string]any{
		"call": v.Call, "sessionSeed": v.SessionSeed, "created": v.Created, "postQuantum": false,
	})["sessionProof"]
	if a, b := string(mustJSON(t, one)), string(mustJSON(t, v.OneSignature)); a != b {
		t.Fatalf("oneSignature: got %s, want %s", a, b)
	}
	both := jobCore(t, "job.sessionProofBuild", map[string]any{
		"call": v.Call, "sessionSeed": v.SessionSeed, "created": v.Created,
		"mldsaSecretKey": v.MldsaSecretKey, "mldsaPublicKey": v.MldsaPublicKey,
	})["sessionProof"]
	checks := append(v.Checks, struct {
		What         string         `json:"what"`
		SessionProof any            `json:"sessionProof"`
		Call         map[string]any `json:"call"`
		Now          string         `json:"now"`
		OK           bool           `json:"ok"`
	}{"a proof made here", both, v.Call, v.Created, true})
	for _, c := range checks {
		said := jobCore(t, "job.sessionProofVerify", map[string]any{
			"sessionProof": c.SessionProof, "call": c.Call, "sessionKey": v.SessionKey, "now": c.Now,
			"sessionMldsaKey": v.SessionMldsaKey, "requirePostQuantum": true,
		})
		if ok := said["problem"] == nil; ok != c.OK {
			t.Errorf("%s: problem %v, want ok %v", c.What, said["problem"], c.OK)
		}
	}
}
