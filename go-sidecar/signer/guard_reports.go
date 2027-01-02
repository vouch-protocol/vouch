package signer

// A guard's reports of tries, sent to the vitals service a job card counts at.
//
// When a job card names this guard in watchedBy (the guard's own DID, from
// WithGuardIdentity), every call it refuses as outside the card (job.isTry)
// is reported to the card's vitals service, with the signed call, its
// arguments, its job pass and its session proof. The vitals service checks
// each one again and may pause that agent. The report goes on a goroutine
// of its own: it never holds up or changes the guard's answer. A report
// that cannot be sent is logged and sent again with the next try.
//
// The core decides which calls go in a report (job.reportNote), so every
// language reports the same calls. This is the Python
// vouch.guard._reports.TryReporter, in Go.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// maxReportTries is the most tries one report carries (the core's limit).
	maxReportTries = 8
	// maxReportsKept is the most agents whose unsent tries are kept at once.
	maxReportsKept = 1000
	// maxReportsWaiting is the most reports waiting to be sent.
	maxReportsWaiting = 1000
)

// reportTaker is a job store that takes reports: a VitalsJobStore.
type reportTaker interface {
	Report(report, card map[string]any) (map[string]any, error)
}

// WithGuardIdentity gives the guard its own key, so it can report tries to
// the vitals service of a job card that names it in watchedBy. The job store
// must be a VitalsJobStore (WithGuardJobStore).
func WithGuardIdentity(identity *AgentIdentity) GuardOption {
	return func(g *Guard) { g.identity = identity }
}

type reportKey struct{ job, member string }

type reportTry struct {
	mark    string
	attempt map[string]any
}

type reportSend struct {
	key  reportKey
	card map[string]any
}

type tryReporter struct {
	identity *AgentIdentity
	store    reportTaker
	// postQuantum signs each report with both of the identity's keys.
	postQuantum bool
	// storeFor is the store for reports under a card: the guard's, with the
	// vitals service's key from the card. Nil: store.
	storeFor func(card map[string]any) reportTaker
	now      func() time.Time // dates each report: the guard's clock
	mu       sync.Mutex
	unsent   map[reportKey][]reportTry
	order    []reportKey
	sent     map[string]bool
	sentList []string
	waiting  chan reportSend
	pending  sync.WaitGroup
	start    sync.Once
	done     atomic.Int64
}

func newTryReporter(identity *AgentIdentity, store JobStore, now func() time.Time, postQuantum bool) (*tryReporter, error) {
	if identity == nil || !identity.signer.HoldsPrivateKey() {
		return nil, errors.New("a guard's identity is a did:key with an Ed25519 key it holds")
	}
	// Said now: a report that cannot be signed would never be sent.
	if postQuantum {
		if err := identity.signer.recordKey(); err != nil {
			return nil, err
		}
	}
	taker, ok := store.(reportTaker)
	if !ok {
		return nil, errors.New("a guard with an identity reports to a vitals service: give it a VitalsJobStore " +
			"(WithGuardJobStore)")
	}
	return &tryReporter{
		identity:    identity,
		store:       taker,
		postQuantum: postQuantum,
		now:         now,
		unsent:      map[reportKey][]reportTry{},
		sent:        map[string]bool{},
		waiting:     make(chan reportSend, maxReportsWaiting),
	}, nil
}

// note is one refused call; it is reported when it is a try under a card
// that names this guard. It never blocks and never changes the answer.
func (r *tryReporter) note(text []byte, call GuardCall, code string) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("Vouch Protocol: a try could not be noted for its report (%v)", p)
		}
	}()
	ask := map[string]any{
		"guard":      r.identity.DID(),
		"code":       code,
		"credential": json.RawMessage(text),
	}
	if call.Arguments != nil {
		ask["arguments"] = call.Arguments
	}
	if pass := jsonObjectOf(call.LivePass); pass != nil {
		ask["livePass"] = pass
	}
	if proof := sessionProofOf(call.SessionProof); proof != nil {
		ask["sessionProof"] = proof
	}
	said, err := jobRule("job.reportNote", ask)
	if err != nil {
		log.Printf("Vouch Protocol: a try could not be noted for its report (%v)", err)
		return
	}
	found, _ := said["try"].(map[string]any)
	if found == nil {
		return
	}
	job, _ := found["job"].(string)
	member, _ := found["member"].(string)
	mark, _ := found["mark"].(string)
	card, _ := found["card"].(map[string]any)
	attempt, _ := found["attempt"].(map[string]any)
	if job == "" || member == "" || mark == "" || card == nil || attempt == nil {
		return
	}
	key := reportKey{job, member}
	r.mu.Lock()
	if r.sent[mark] {
		r.mu.Unlock()
		return
	}
	tries, known := r.unsent[key]
	if !known {
		r.order = append(r.order, key)
	}
	for _, t := range tries {
		if t.mark == mark {
			r.mu.Unlock()
			return
		}
	}
	tries = append(tries, reportTry{mark, attempt})
	if len(tries) > maxReportTries {
		tries = tries[len(tries)-maxReportTries:]
	}
	r.unsent[key] = tries
	for len(r.order) > maxReportsKept {
		delete(r.unsent, r.order[0])
		r.order = r.order[1:]
	}
	r.mu.Unlock()
	r.pending.Add(1)
	select {
	case r.waiting <- reportSend{key, card}:
	default:
		r.pending.Done()
		log.Printf("Vouch Protocol: too many reports waiting; this one goes with the next")
		return
	}
	r.start.Do(func() { go r.run() })
}

func (r *tryReporter) run() {
	for next := range r.waiting {
		r.send(next)
		r.pending.Done()
	}
}

func (r *tryReporter) send(next reportSend) {
	r.mu.Lock()
	batch := append([]reportTry(nil), r.unsent[next.key]...)
	r.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	err := func() error {
		seed, err := r.identity.ownerSeed()
		if err != nil {
			return err
		}
		defer clear(seed)
		tries := make([]any, len(batch))
		for i, t := range batch {
			tries[i] = t.attempt
		}
		ask := map[string]any{
			"kind": "guard", "by": r.identity.DID(), "job": next.key.job,
			"member": next.key.member, "tries": tries, "now": jobTime(r.now()),
		}
		if r.postQuantum {
			done, err := r.identity.signer.mldsaMembers(ask)
			if err != nil {
				return err
			}
			defer done()
		} else {
			ask["postQuantum"] = false
		}
		made, err := jobRuleWithSeed("job.reportBuild", ask, seed)
		if err != nil {
			return err
		}
		report, _ := made["report"].(map[string]any)
		if report == nil {
			return errors.New("the core built no report")
		}
		store := r.store
		if r.storeFor != nil {
			store = r.storeFor(next.card)
		}
		_, err = store.Report(report, next.card)
		return err
	}()
	if err != nil {
		log.Printf("Vouch Protocol: a report of %d tries by %s could not be sent (%v); it goes with the next try",
			len(batch), next.key.member, err)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	left := r.unsent[next.key][:0]
	for _, t := range r.unsent[next.key] {
		inBatch := false
		for _, b := range batch {
			inBatch = inBatch || b.mark == t.mark
		}
		if !inBatch {
			left = append(left, t)
		}
	}
	if len(left) == 0 {
		delete(r.unsent, next.key)
		for i, k := range r.order {
			if k == next.key {
				r.order = append(r.order[:i], r.order[i+1:]...)
				break
			}
		}
	} else {
		r.unsent[next.key] = left
	}
	for _, b := range batch {
		if !r.sent[b.mark] {
			r.sent[b.mark] = true
			r.sentList = append(r.sentList, b.mark)
		}
	}
	for len(r.sentList) > maxReportsKept*maxReportTries {
		delete(r.sent, r.sentList[0])
		r.sentList = r.sentList[1:]
	}
	r.done.Add(1)
}

// ReportsSent is how many reports of tries this guard has sent and the
// vitals service signed that it read. Zero for a guard with no identity.
func (g *Guard) ReportsSent() int {
	if g.reporter == nil {
		return 0
	}
	return int(g.reporter.done.Load())
}

// Report sends a signed report of tries (job.reportBuild) to the vitals
// service: {counted, pause?}, how many of its tries were new real ones, and
// the pause id when they paused the agent. A guard made with
// WithGuardIdentity sends these itself.
func (s *VitalsJobStore) Report(report, card map[string]any) (map[string]any, error) {
	body := map[string]any{"report": report, "card": card}
	reply, err := s.postOnceMore("/report", body)
	if err != nil {
		return nil, err
	}
	if ok, _ := reply["ok"].(bool); !ok {
		reasons, _ := reply["reasons"].([]any)
		why := "refused"
		if len(reasons) > 0 {
			why = fmt.Sprint(reasons[0])
		}
		return nil, fmt.Errorf("the vitals service said %s", why)
	}
	signed, _ := reply["answer"].(map[string]any)
	if signed == nil {
		return nil, errors.New("the vitals service sent no signed answer")
	}
	said, err := s.verified("report", body, signed, "", time.Time{})
	if err != nil {
		return nil, err
	}
	if said["answer"] != "read" {
		return nil, errors.New("the vitals service did not say it read the report")
	}
	out := map[string]any{"counted": said["counted"]}
	if pause, ok := said["pause"].(string); ok {
		out["pause"] = pause
	}
	return out, nil
}
