package signer

// Job passes, on the agent's side. A call under a job card that a vitals
// service counts needs two things beside it: a job pass from that service, and
// a session proof by the agent's session key. AgentIdentity.StartHeartbeatsAt
// opens the session, and AgentIdentity.Call and SignTools then send both.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// vitalsSendTimeout is how long one request to a vitals service may take.
const vitalsSendTimeout = 10 * time.Second

// jobBeats is what the heartbeats keep for the job card they run under, in
// memory only.
type jobBeats struct {
	card      map[string]any
	vitals    *vitalsAt
	onProblem func(string)
	held      any // the latest job pass
}

// vitalsAt is a heartbeat target at an address.
type vitalsAt struct{ store *VitalsJobStore }

func (v *vitalsAt) DID() string { return v.store.vitals }

func (v *vitalsAt) Answer(heartbeat any) (map[string]any, error) {
	body, ok := heartbeat.(map[string]any)
	if !ok {
		return nil, errors.New("a heartbeat is a JSON object")
	}
	return v.store.post("/heartbeat", body)
}

// HeartbeatsAtOptions is what StartHeartbeatsAt can also say. New in 5.1.0.
type HeartbeatsAtOptions struct {
	// Card is the job card. Nil: the one the agent holds.
	Card map[string]any
	// Every is how often to send (0: 60 seconds).
	Every time.Duration
	// OnProblem, when set, hears each refusal or failed send in plain words.
	OnProblem func(string)
}

// StartHeartbeatsAt sends heartbeats to the vitals service at address that
// counts the job card this agent works under, until StopHeartbeats. Its calls
// under the card then carry the job pass and session proof that service gives:
// Call and SignTools send them. The service is the one the card names
// (countedAt.vitals). New in 5.1.0.
//
//	helper, err := lead.Helper([]string{"look_up"}, signer.HelperOptions{})
//	err = helper.StartHeartbeatsAt("http://127.0.0.1:8088", signer.HeartbeatsAtOptions{})
func (a *AgentIdentity) StartHeartbeatsAt(address string, opts HeartbeatsAtOptions) error {
	card := opts.Card
	if card == nil {
		chain, err := a.heldChain(nil)
		if err != nil {
			return err
		}
		card = chain[0]
	}
	made, err := jobRule("job.passContext", map[string]any{"credential": card})
	if err != nil {
		return err
	}
	context, _ := made["job"].(map[string]any)
	vitals, _ := context["vitals"].(string)
	if vitals == "" {
		return errors.New("the job card is not counted at a vitals service (countedAt.vitals)")
	}
	// The key the card names beside its vitals service checks the second
	// signature of that service's answers, as the card's DID names it.
	held, err := jobRule("job.heldVitalsKeys", map[string]any{"card": card})
	if err != nil {
		return err
	}
	keys, _ := held["keys"].(map[string]any)
	key, _ := keys["mldsa"].(string)
	store, err := NewVitalsJobStore(address, VitalsJobStoreOptions{Vitals: vitals, StoreID: vitals, Timeout: vitalsSendTimeout, MLDSAKey: key})
	if err != nil {
		return err
	}
	every := opts.Every
	if every == 0 {
		every = time.Minute
	}
	target := &vitalsAt{store}
	return a.startBeats(target, every, opts.OnProblem, &jobBeats{card: card, vitals: target, onProblem: opts.OnProblem})
}

// jobSession is the current session's id and its key, or nil for a session
// made without one.
func (h *HeartbeatSession) jobSession() (string, *jobKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	id, _ := h.view()["sessionId"].(string)
	return id, h.job
}

func beatsOf(did string) *beatsState {
	beatsMu.Lock()
	defer beatsMu.Unlock()
	return beatsByDID[did]
}

// JobPass is the job pass for the card of StartHeartbeatsAt, or nil. It is
// asked for when there is none or it has 10 seconds left or less, so this may
// wait for the vitals service. Send it with each call under the card, together
// with SessionProof. New in 5.1.0.
func (a *AgentIdentity) JobPass() map[string]any {
	b := beatsOf(a.DID())
	if b == nil {
		return nil
	}
	id, key := b.session.jobSession()
	b.jobMu.Lock()
	job := b.job
	if job == nil || key == nil {
		b.jobMu.Unlock()
		return nil
	}
	pass, err := a.askJobPass(job, id, key)
	b.jobMu.Unlock()
	if err != nil && job.onProblem != nil {
		job.onProblem("the vitals service gave no job pass: " + err.Error())
	}
	return pass
}

func (a *AgentIdentity) askJobPass(job *jobBeats, sessionID string, key *jobKey) (map[string]any, error) {
	named := map[string]any{"sessionId": key.sessionID, "sessionKey": key.publicKey()}
	if key.mldsa != nil {
		second, err := sessionMLDSAKeyOf(key.mldsa)
		if err != nil {
			return nil, err
		}
		named["sessionMldsaKey"] = second
	}
	asked, err := jobRule("job.passAsk", map[string]any{
		"agent": a.DID(), "sessionId": sessionID, "key": named, "card": job.card, "held": job.held,
		"vitals": job.vitals.DID(), "now": heartbeatNow(),
	})
	if err != nil {
		return nil, err
	}
	input, ok := asked["signingInput"].(string)
	if !ok {
		pass, _ := asked["jobPass"].(map[string]any)
		return pass, nil
	}
	bytes, err := base64.StdEncoding.DecodeString(input)
	if err != nil {
		return nil, err
	}
	signature, err := a.signer.signBytes(bytes)
	if err != nil {
		return nil, err
	}
	send := map[string]any{
		"request": asked["request"], "signature": base64.StdEncoding.EncodeToString(signature), "card": job.card,
	}
	// A session with an ML-DSA session key asks with both signatures.
	if key.mldsa != nil {
		done, err := a.signer.mldsaMembers(send)
		if err != nil {
			return nil, err
		}
		defer done()
	}
	sent, err := jobRule("job.passSend", send)
	if err != nil {
		return nil, err
	}
	body, _ := sent["body"].(map[string]any)
	answer, err := job.vitals.store.post("/job-pass", body)
	if err != nil {
		return nil, err
	}
	taken, err := jobRule("job.passTake", map[string]any{"answer": answer, "agent": a.DID(), "key": named, "card": job.card})
	if err != nil {
		return nil, err
	}
	pass, _ := taken["jobPass"].(map[string]any)
	if pass == nil {
		if reasons, _ := answer["reasons"].([]any); len(reasons) > 0 {
			return nil, fmt.Errorf("%v", reasons[0])
		}
		return nil, errors.New("its answer holds no pass for this agent")
	}
	job.held = pass
	return pass, nil
}

// SessionProof is the session proof of the signed call credential, by this
// agent's session key: what a call under a card counted at a vitals service
// needs beside its job pass. Nil before StartHeartbeatsAt. New in 5.1.0.
func (a *AgentIdentity) SessionProof(credential map[string]any) (map[string]any, error) {
	b := beatsOf(a.DID())
	if b == nil {
		return nil, nil
	}
	_, key := b.session.jobSession()
	if key == nil {
		return nil, nil
	}
	ask := map[string]any{
		"call": credential, "sessionSeed": hex.EncodeToString(key.seed), "created": heartbeatNow(),
		"postQuantum": key.mldsa != nil,
	}
	// A session with an ML-DSA session key signs its proofs with both keys.
	if key.mldsa != nil {
		secret, err := key.mldsa.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("marshal ML-DSA private: %w", err)
		}
		defer clear(secret)
		ask["mldsaSecretKey"] = base64.StdEncoding.EncodeToString(secret)
		ask["mldsaPublicKey"] = base64.StdEncoding.EncodeToString(mldsaPublicBytes(mldsaPublicOf(key.mldsa)))
	}
	made, err := jobRule("job.sessionProofBuild", ask)
	if err != nil {
		return nil, err
	}
	proof, _ := made["sessionProof"].(map[string]any)
	return proof, nil
}

// passesFor is what goes with a call under a job card that a vitals service
// counts: the job pass, and the proof for this credential. Both are nil for any
// other call, and for an agent whose heartbeats do not run under the card.
func (a *AgentIdentity) passesFor(credential map[string]any) (livePass, sessionProof any) {
	if beatsOf(a.DID()) == nil {
		return nil, nil
	}
	made, err := jobRule("job.passContext", map[string]any{"credential": credential})
	if err != nil || made["job"] == nil {
		return nil, nil
	}
	if pass := a.JobPass(); pass != nil {
		livePass = pass
	}
	if proof, err := a.SessionProof(credential); err == nil && proof != nil {
		sessionProof = proof
	}
	return livePass, sessionProof
}

// callMeta is the _meta of one signed call to an MCP server.
func (a *AgentIdentity) callMeta(credential map[string]any) (json.RawMessage, error) {
	meta := map[string]any{CredentialMetaKey: credential}
	livePass, sessionProof := a.passesFor(credential)
	if livePass != nil {
		meta[LivePassMetaKey] = livePass
	}
	if sessionProof != nil {
		meta[SessionProofMetaKey] = sessionProof
	}
	return core.Marshal(meta)
}
